// SPDX-License-Identifier: GPL-2.0-only
/* Basic VM-wide TRBE selection, register state and context switch tests. */

#include <errno.h>
#include <linux/bitfield.h>

#include "kvm_util.h"
#include "processor.h"
#include "test_util.h"
#include "ucall_common.h"
#include "vgic.h"

#define TRBE_REG(name) KVM_ARM64_SYS_REG(SYS_##name)
#define TRBSR_TEST_VALUE (TRBSR_EL1_MSS2_MASK | TRBSR_EL1_EC_MASK | \
			 TRBSR_EL1_TRG | TRBSR_EL1_WRAP | TRBSR_EL1_EA | \
			 TRBSR_EL1_S | TRBSR_EL1_MSS_MASK)

static void guest_code(void)
{
	u64 id = read_sysreg_s(SYS_TRBIDR_EL1);
	u64 filter = FIELD_PREP(TRFCR_EL1_TS_MASK, TRFCR_EL1_TS_PHYSICAL);
	/* A 64 KiB step covers every alignment encoded by TRBIDR_EL1.Align. */
	u64 base = (guest_get_vcpuid() + 1) * 0x10000;
	u64 limit = base + 0x10000;

	GUEST_ASSERT_EQ(id & ~TRBIDR_EL1_Align, 0);
	write_sysreg_s(TRBSR_TEST_VALUE | TRBSR_EL1_DAT | TRBSR_EL1_RES0,
		       SYS_TRBSR_EL1);
	GUEST_ASSERT_EQ(read_sysreg_s(SYS_TRBSR_EL1), TRBSR_TEST_VALUE);
	write_sysreg_s(TRBMAR_EL1_PAS_MASK | 0x5a, SYS_TRBMAR_EL1);
	GUEST_ASSERT_EQ(read_sysreg_s(SYS_TRBMAR_EL1), 0x5a);
	write_sysreg_s(filter | TRFCR_EL1_ExTRE | TRFCR_EL1_RES0,
		       SYS_TRFCR_EL1);
	GUEST_ASSERT_EQ(read_sysreg_s(SYS_TRFCR_EL1), filter);

	write_sysreg_s(0, SYS_TRBLIMITR_EL1);
	write_sysreg_s(base, SYS_TRBBASER_EL1);
	write_sysreg_s(base, SYS_TRBPTR_EL1);
	write_sysreg_s(base, SYS_TRBTRG_EL1);
	write_sysreg_s(limit, SYS_TRBLIMITR_EL1);
	GUEST_SYNC(0);
	GUEST_ASSERT_EQ(read_sysreg_s(SYS_TRBSR_EL1), TRBSR_TEST_VALUE);
	GUEST_ASSERT_EQ(read_sysreg_s(SYS_TRBBASER_EL1), base);
	GUEST_ASSERT_EQ(read_sysreg_s(SYS_TRBPTR_EL1), base);
	GUEST_ASSERT_EQ(read_sysreg_s(SYS_TRBTRG_EL1), base);
	GUEST_ASSERT_EQ(read_sysreg_s(SYS_TRBLIMITR_EL1), limit);
	GUEST_DONE();
}

static void run_guest(struct kvm_vcpu *vcpu, u64 expected_ucall)
{
	struct ucall uc;

	vcpu_run(vcpu);
	switch (get_ucall(vcpu, &uc)) {
	case UCALL_ABORT:
		REPORT_GUEST_ASSERT(uc);
		break;
	case UCALL_SYNC:
	case UCALL_DONE:
		TEST_ASSERT_EQ(uc.cmd, expected_ucall);
		break;
	default:
		TEST_FAIL("Unexpected ucall %lu", uc.cmd);
	}
}

int main(void)
{
	struct kvm_vcpu *vcpu0, *vcpu1;
	struct kvm_vm *vm;
	u64 dfr0, id, val;
	int ppi, ret;

	vm = vm_create(1);
	vcpu0 = vm_vcpu_add(vm, 0, guest_code);
	dfr0 = vcpu_get_reg(vcpu0, TRBE_REG(ID_AA64DFR0_EL1));
	TEST_ASSERT_EQ(FIELD_GET(ID_AA64DFR0_EL1_TraceBuffer, dfr0), 0);
	TEST_ASSERT_EQ(FIELD_GET(ID_AA64DFR0_EL1_ExtTrcBuff, dfr0), 0);
	ret = __vcpu_get_reg(vcpu0, TRBE_REG(TRBIDR_EL1), &id);
	TEST_ASSERT(ret < 0 && errno == ENOENT,
		    "TRBIDR visible without VM capability: ret=%d errno=%d",
		    ret, errno);
	kvm_vm_free(vm);

	TEST_REQUIRE(kvm_has_cap(KVM_CAP_ARM_TRBE));
	TEST_REQUIRE(kvm_supports_vgic_v3());

	vm = vm_create(2);
	vm_enable_cap(vm, KVM_CAP_ARM_TRBE, 0);
	vcpu0 = vm_vcpu_add(vm, 0, guest_code);
	vcpu1 = vm_vcpu_add(vm, 1, guest_code);
	kvm_arch_vm_finalize_vcpus(vm);

	ret = __vm_enable_cap(vm, KVM_CAP_ARM_TRBE, 0);
	TEST_ASSERT(ret < 0 && errno == EBUSY,
		    "TRBE enabled after vCPU creation: ret=%d errno=%d", ret, errno);

	dfr0 = vcpu_get_reg(vcpu0, TRBE_REG(ID_AA64DFR0_EL1));
	TEST_ASSERT_EQ(FIELD_GET(ID_AA64DFR0_EL1_TraceBuffer, dfr0), 1);
	TEST_ASSERT_EQ(FIELD_GET(ID_AA64DFR0_EL1_TraceFilt, dfr0), 1);
	TEST_ASSERT_EQ(FIELD_GET(ID_AA64DFR0_EL1_ExtTrcBuff, dfr0), 0);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu1, TRBE_REG(ID_AA64DFR0_EL1)), dfr0);

	ret = __vcpu_set_reg(vcpu0, TRBE_REG(ID_AA64DFR0_EL1),
			     dfr0 & ~ID_AA64DFR0_EL1_TraceBuffer);
	TEST_ASSERT(ret < 0 && errno == EINVAL,
		    "ID register selected TRBE: ret=%d errno=%d", ret, errno);

	id = vcpu_get_reg(vcpu0, TRBE_REG(TRBIDR_EL1));
	TEST_ASSERT_EQ(id & ~TRBIDR_EL1_Align, 0);
	ret = __vcpu_set_reg(vcpu0, TRBE_REG(TRBIDR_EL1), id ^ 1);
	TEST_ASSERT(ret < 0 && errno == EINVAL,
		    "TRBIDR changed: ret=%d errno=%d", ret, errno);

	val = 0x2000 | TRBLIMITR_EL1_XE | TRBLIMITR_EL1_nVM |
	      TRBLIMITR_EL1_RES0;
	vcpu_set_reg(vcpu0, TRBE_REG(TRBLIMITR_EL1), val);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu0, TRBE_REG(TRBLIMITR_EL1)),
		       0x2000 | TRBLIMITR_EL1_nVM);
	vcpu_set_reg(vcpu0, TRBE_REG(TRBBASER_EL1),
		     0x1000 | TRBBASER_EL1_RES0);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu0, TRBE_REG(TRBBASER_EL1)), 0x1000);
	vcpu_set_reg(vcpu0, TRBE_REG(TRBPTR_EL1), 0x1000);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu0, TRBE_REG(TRBPTR_EL1)), 0x1000);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu1, TRBE_REG(TRBPTR_EL1)), 0);
	vcpu_set_reg(vcpu0, TRBE_REG(TRBTRG_EL1),
		     0x1000 | TRBTRG_EL1_RES0);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu0, TRBE_REG(TRBTRG_EL1)), 0x1000);
	vcpu_set_reg(vcpu0, TRBE_REG(TRBLIMITR_EL1), 0);
	vcpu_set_reg(vcpu0, TRBE_REG(TRBSR_EL1), TRBSR_TEST_VALUE |
		     TRBSR_EL1_IRQ | TRBSR_EL1_DAT | TRBSR_EL1_RES0);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu0, TRBE_REG(TRBSR_EL1)),
		       TRBSR_TEST_VALUE | TRBSR_EL1_IRQ);
	vcpu_set_reg(vcpu0, TRBE_REG(TRBSR_EL1), 0);
	vcpu_set_reg(vcpu0, TRBE_REG(TRBMAR_EL1),
		     TRBMAR_EL1_PAS_MASK | 0x5a);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu0, TRBE_REG(TRBMAR_EL1)), 0x5a);
	val = FIELD_PREP(TRFCR_EL1_TS_MASK, TRFCR_EL1_TS_PHYSICAL);
	vcpu_set_reg(vcpu0, TRBE_REG(TRFCR_EL1),
		     val | TRFCR_EL1_ExTRE | TRFCR_EL1_RES0);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu0, TRBE_REG(TRFCR_EL1)), val);

	ppi = 0;
	ret = __vcpu_device_attr_set(vcpu0, KVM_ARM_VCPU_TRBE_CTRL,
				     KVM_ARM_VCPU_TRBE_IRQ, &ppi);
	TEST_ASSERT(ret < 0 && errno == EINVAL,
		    "Invalid TRBE PPI accepted: ret=%d errno=%d", ret, errno);
	ppi = 22;
	vcpu_device_attr_set(vcpu0, KVM_ARM_VCPU_TRBE_CTRL,
			     KVM_ARM_VCPU_TRBE_IRQ, &ppi);

	run_guest(vcpu0, UCALL_SYNC);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu0, TRBE_REG(TRBSR_EL1)),
		       TRBSR_TEST_VALUE);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu0, TRBE_REG(TRBBASER_EL1)), 0x10000);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu0, TRBE_REG(TRBPTR_EL1)), 0x10000);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu0, TRBE_REG(TRBTRG_EL1)), 0x10000);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu0, TRBE_REG(TRBLIMITR_EL1)), 0x20000);
	run_guest(vcpu1, UCALL_SYNC);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu1, TRBE_REG(TRBBASER_EL1)), 0x20000);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu1, TRBE_REG(TRBPTR_EL1)), 0x20000);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu1, TRBE_REG(TRBTRG_EL1)), 0x20000);
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu1, TRBE_REG(TRBLIMITR_EL1)), 0x30000);
	run_guest(vcpu0, UCALL_DONE);
	run_guest(vcpu1, UCALL_DONE);

	ret = __vcpu_device_attr_set(vcpu0, KVM_ARM_VCPU_TRBE_CTRL,
				     KVM_ARM_VCPU_TRBE_IRQ, &ppi);
	TEST_ASSERT(ret < 0 && errno == EBUSY,
		    "TRBE PPI changed after run: ret=%d errno=%d", ret, errno);

	kvm_vm_free(vm);
	return 0;
}
