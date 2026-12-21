// SPDX-License-Identifier: GPL-2.0
/*
 * vgic_v4_wfi - verify that a GICv4.1 vCPU blocked in WFI with Group 1
 * disabled wakes up when another vCPU re-enables Group 1 at the
 * distributor and sends a direct vSGI.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>
#include <linux/sizes.h>

#include "kvm_util.h"
#include "delay.h"
#include "gic.h"
#include "gic_v3.h"
#include "vgic.h"
#include "ucall.h"
#include "kselftest.h"

#define SGI_ID			1
#define ROUNDS			5
#define RELOAD_WAIT_US		10000
#define SYNC_DIST_DISABLED	1

static int stage;
static bool spinner_ready;
static bool stop_spinner;

static inline u32 read_iar(int group)
{
	if (group)
		return read_sysreg_s(SYS_ICC_IAR1_EL1);

	return read_sysreg_s(SYS_ICC_IAR0_EL1);
}

static inline void write_eoi(u32 intid, int group)
{
	if (group)
		write_sysreg_s(intid, SYS_ICC_EOIR1_EL1);
	else
		write_sysreg_s(intid, SYS_ICC_EOIR0_EL1);
	isb();
}

static inline void send_sgi(u16 cpuid, u8 id, int group)
{
	u64 val = ((u64)id << ICC_SGI1R_SGI_ID_SHIFT) | BIT(cpuid);

	if (group)
		write_sysreg(val, icc_sgi1r_el1);
	else
		write_sysreg(val, icc_sgi0r_el1);

	isb();
}

static void guest_code(int group)
{
	gic_init(GIC_V3, 2);

	if (guest_get_vcpuid() == 0) {
		u32 intid;

		local_irq_disable();
		gic_irq_set_group(SGI_ID, group);
		gic_irq_enable(SGI_ID);
		WRITE_ONCE(stage, 1);

		while (READ_ONCE(stage) < 2)
			cpu_relax();

		while ((intid = read_iar(group)) == IAR_SPURIOUS)
			wfi();

		GUEST_ASSERT_EQ(intid, SGI_ID);

		write_eoi(intid, group);
	} else {
		u32 grpmask = group ? GICD_CTLR_ENABLE_SS_G1 : GICD_CTLR_ENABLE_SS_G0;
		u32 ctlr, val;

		while (READ_ONCE(stage) < 1)
			cpu_relax();

		/* Enable direct vSGIs with both groups disabled */
		ctlr = readl(GICD_BASE_GVA + GICD_CTLR);
		val = ctlr & ~(GICD_CTLR_ENABLE_SS_G1 | GICD_CTLR_ENABLE_SS_G0);
		val |= GICD_CTLR_nASSGIreq;
		writel(val, GICD_BASE_GVA + GICD_CTLR);
		val = readl(GICD_BASE_GVA + GICD_CTLR);
		GUEST_ASSERT((val & GICD_CTLR_nASSGIreq) &&
			     !(val & (GICD_CTLR_ENABLE_SS_G1 | GICD_CTLR_ENABLE_SS_G0)));

		WRITE_ONCE(stage, 2);
		GUEST_SYNC(SYNC_DIST_DISABLED);

		/* Enable the required group */
		val |= grpmask;
		writel(val, GICD_BASE_GVA + GICD_CTLR);
		val = readl(GICD_BASE_GVA + GICD_CTLR);
		GUEST_ASSERT((val & GICD_CTLR_nASSGIreq) &&
			     (val & grpmask));

		udelay(RELOAD_WAIT_US);
		send_sgi(0, SGI_ID, group);
	}

	GUEST_DONE();
}

struct vcpu_thread_args {
	struct kvm_vcpu *vcpu;
	struct kvm_vcpu *target;
	unsigned long group;
	int cpu;
};

static void *spinner_fn(void *arg)
{
	pin_self_to_cpu(*(int *)arg);
	WRITE_ONCE(spinner_ready, true);
	while (!READ_ONCE(stop_spinner))
		cpu_relax();
	return NULL;
}

static void wait_for_vcpu0_blocking(struct kvm_vcpu *vcpu0)
{
	u64 wfi = 0, blocking = 0;
	int i;

	for (i = 0; i < 2000; i++) {
		wfi = vcpu_get_stat(vcpu0, wfi_exit_stat);
		blocking = vcpu_get_stat(vcpu0, blocking);
		if (wfi > 0 && blocking == 1)
			return;
		usleep(1000);
	}

	if (!wfi)
		ksft_exit_skip("vCPU 0 did not trap WFI\n");

	ksft_exit_fail_msg("vCPU 0 trapped WFI (%lu) but blocking=%lu\n",
			   wfi, blocking);
}

static void *run_vcpu(void *arg)
{
	struct vcpu_thread_args *a = arg;
	struct ucall uc;

	vcpu_args_set(a->vcpu, 1, (void *)a->group);

	pin_self_to_cpu(a->cpu);
	for (;;) {
		vcpu_run(a->vcpu);
		switch (get_ucall(a->vcpu, &uc)) {
		case UCALL_SYNC:
			TEST_ASSERT_EQ(uc.args[1], SYNC_DIST_DISABLED);
			wait_for_vcpu0_blocking(a->target);
			break;
		case UCALL_DONE:
			return NULL;
		case UCALL_ABORT:
			REPORT_GUEST_ASSERT(uc);
			break;
		default:
			TEST_FAIL("vcpu %u unexpected exit %u (ucall %lu)",
				  a->vcpu->id, a->vcpu->run->exit_reason, uc.cmd);
		}
	}
}

static bool has_gicv4_1_vsgi(u32 *iidr)
{
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;
	u32 typer2 = 0;

	vm = vm_create_with_one_vcpu(&vcpu, NULL);
	if (vm->arch.has_gic) {
		kvm_device_attr_get(vm->arch.gic_fd,
				    KVM_DEV_ARM_VGIC_GRP_DIST_REGS,
				    GICD_TYPER2, &typer2);
		kvm_device_attr_get(vm->arch.gic_fd,
				    KVM_DEV_ARM_VGIC_GRP_DIST_REGS,
				    GICD_IIDR, iidr);
	}
	kvm_vm_free(vm);
	return !!(typer2 & GICD_TYPER2_nASSGIcap);
}

static int pick_two_cpus(int cpus[2])
{
	cpu_set_t set;
	int c, found = 0;

	TEST_ASSERT(!sched_getaffinity(0, sizeof(set), &set),
		    "sched_getaffinity failed: %d", errno);

	for (c = 0; c < CPU_SETSIZE && found < 2; c++) {
		if (CPU_ISSET(c, &set))
			cpus[found++] = c;
	}
	return found == 2 ? 0 : -1;
}

static int join_with_deadline(pthread_t tid, const struct timespec *deadline)
{
	int rc = pthread_timedjoin_np(tid, NULL, deadline);

	TEST_ASSERT(!rc || (rc == ETIMEDOUT), "pthread_timedjoin_np failed: %d", rc);
	return rc;
}

static void run_round(int cpu0, int cpu1, int group)
{
	struct vcpu_thread_args a0, a1;
	struct kvm_vcpu *vcpus[2];
	struct kvm_vm *vm;
	pthread_t t0, t1, spin;
	struct timespec deadline;
	int rc, rc0, rc1, i;

	WRITE_ONCE(spinner_ready, false);
	WRITE_ONCE(stop_spinner, false);

	vm = vm_create_with_vcpus(2, guest_code, vcpus);
	TEST_ASSERT(vm->arch.has_gic, "Failed to create vGICv3");
	if (kvm_has_cap(KVM_CAP_HALT_POLL))
		vm_enable_cap(vm, KVM_CAP_HALT_POLL, 0);

	a0 = (struct vcpu_thread_args){ .vcpu = vcpus[0], .cpu = cpu0, .group = group };
	a1 = (struct vcpu_thread_args){ .vcpu = vcpus[1], .target = vcpus[0], .cpu = cpu1,
		.group = group };

	rc = clock_gettime(CLOCK_REALTIME, &deadline);
	TEST_ASSERT(!rc, "clock_gettime failed: %d", errno);
	deadline.tv_sec += 4;

	/* Keep cpu0 busy so single_task_running() is false and WFI traps */
	rc = pthread_create(&spin, NULL, spinner_fn, &cpu0);
	TEST_ASSERT(!rc, "pthread_create(spinner) failed: %d", rc);
	for (i = 0; i < 10000 && !READ_ONCE(spinner_ready); i++)
		usleep(100);
	TEST_ASSERT(READ_ONCE(spinner_ready), "spinner failed to start");

	rc = pthread_create(&t0, NULL, run_vcpu, &a0);
	TEST_ASSERT(!rc, "pthread_create(vcpu0) failed: %d", rc);
	rc = pthread_create(&t1, NULL, run_vcpu, &a1);
	TEST_ASSERT(!rc, "pthread_create(vcpu1) failed: %d", rc);

	rc1 = join_with_deadline(t1, &deadline);
	rc0 = join_with_deadline(t0, &deadline);

	WRITE_ONCE(stop_spinner, true);
	rc = pthread_join(spin, NULL);
	TEST_ASSERT(!rc, "pthread_join(spinner) failed: %d", rc);

	if (rc1)
		ksft_test_result_fail("%s\n", "vCPU 1 timed out before sending SGI");
	else if (rc0)
		ksft_test_result_fail("%s\n", "vCPU 0 missed SGI wakeup in WFI");
	else
		ksft_test_result_pass("Woke up from WFI\n");
	kvm_vm_free(vm);
}

int main(void)
{
	int cpus[2], i;
	u32 iidr;

	if (!kvm_has_cap(KVM_CAP_BINARY_STATS_FD))
		ksft_exit_skip("KVM_CAP_BINARY_STATS_FD not supported\n");

	if (!has_gicv4_1_vsgi(&iidr))
		ksft_exit_skip("GICv4.1 direct vSGIs not supported\n");

	if (pick_two_cpus(cpus))
		ksft_exit_skip("Need at least 2 online CPUs\n");

	ksft_print_header();
	ksft_set_plan(ROUNDS * 2);

	ksft_print_msg("Testing G0 SGIs\n");
	for (i = 0; i < ROUNDS; i++) {
		int rev = FIELD_GET(GICD_IIDR_REVISION_MASK, iidr);
		if (rev >= 4)
			run_round(cpus[0], cpus[1], 0);
		else
			ksft_test_result_skip("Broken G0 SGIs on vgic rev %d\n", rev);
	}

	ksft_print_msg("Testing G1 SGIs\n");
	for (i = 0; i < ROUNDS; i++)
		run_round(cpus[0], cpus[1], 1);

	ksft_finished();
}
