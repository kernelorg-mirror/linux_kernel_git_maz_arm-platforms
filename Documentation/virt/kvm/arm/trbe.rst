.. SPDX-License-Identifier: GPL-2.0

=============================
Trace Buffer Extension (TRBE)
=============================

KVM can expose a per-vCPU TRBE buffer to an AArch64 guest on a VHE host. The
first implementation exposes TRBE v1.0 and uses the host's CoreSight ETE or
ETM perf session as the trace source. Userspace must arrange for that source to
trace the guest; TRBE is only the sink. If no source is active, the guest can
program its buffer but no trace is produced.

VM setup
========

1. Build the host with ``CONFIG_CORESIGHT_TRBE=y`` and check
   ``KVM_CAP_ARM_TRBE``. The capability is available only after the built-in
   CoreSight TRBE driver has registered a physical PPI on a CPU with VHE,
   FEAT_FGT, TRBE, and trace filtering. CPUs affected by the unsupported TRBE
   buffer errata or restricted to virtual-address buffers are excluded.
2. Enable ``KVM_CAP_ARM_TRBE`` on the VM before creating any vCPU. The
   capability chooses a compatible CPU set. The enabled VM cannot run on a CPU
   outside that set.
3. Create the vCPUs and an in-kernel VGIC. Initialize the VGIC, then set the
   common guest PPI with ``KVM_SET_DEVICE_ATTR`` on any vCPU using group
   ``KVM_ARM_VCPU_TRBE_CTRL`` and attribute ``KVM_ARM_VCPU_TRBE_IRQ``. The
   attribute data is an ``int`` containing a valid guest PPI number. The
   attribute can be set only before the first vCPU run. KVM reserves that PPI
   on each vCPU before it first runs.

The capability cannot be selected by changing an ID register. An enabled VM
exposes ``ID_AA64DFR0_EL1.TraceBuffer=1`` and ``TraceFilt=1``; a VM without
the capability exposes neither. The fields are immutable through
``KVM_SET_ONE_REG``. Nested vCPUs are incompatible with the capability.

Guest register model
====================

KVM saves and exposes ``TRBLIMITR_EL1``, ``TRBPTR_EL1``, ``TRBBASER_EL1``,
``TRBSR_EL1``, ``TRBMAR_EL1``, ``TRBTRG_EL1``, and ``TRFCR_EL1`` through the
normal one-register interface. ``TRBIDR_EL1`` is read-only and reports the
alignment supported by every CPU selected for the VM. Its virtual value does
not advertise MPAM or external buffer modes.

The guest buffer starts disabled. KVM accepts guest virtual addresses
(``TRBLIMITR_EL1.nVM=0``) or guest intermediate physical addresses
(``TRBLIMITR_EL1.nVM=1``) in fill or wrap mode. Virtual buffers use guest
stage-1 and stage-2 translation; intermediate physical buffers use stage-2
translation. The buffer must be backed by writable memory. Virtual address
mode also requires stable guest stage-1 mappings while the buffer is enabled.
The guest must place the base, pointer, and limit in a valid range with the
required alignment before setting ``TRBLIMITR_EL1.E``.
Guest accesses to ``TRBBASER_EL1``, ``TRBLIMITR_EL1``, ``TRBPTR_EL1``, and
``TRBTRG_EL1`` go directly to hardware. Hardware applies the programming
restrictions, including for ``TRBLIMITR_EL1.XE`` when the host implements
external buffer mode. KVM saves and restores these registers at each world
switch. A guest may therefore observe host behavior for fields that its
virtual ID does not advertise.
``KVM_SET_ONE_REG`` applies the VM's RESx masks to the saved state, but does not
validate the buffer configuration before the vCPU runs. Trapped writes to the
remaining TRBE registers also ignore reserved and unsupported bits.

The trace filter accepts virtual timestamps when tracing is enabled. Other
timestamp selections leave tracing disabled. KVM combines the guest's trace
filter with the filter selected by the host's CoreSight source, so host perf
policy still controls whether guest trace is generated.

KVM drains and disables the active buffer during each VHE world switch, while
its translation context is still active. A trace-buffer fault is reported in
the saved guest status. The CoreSight handler uses the saved
``TRBSR_EL1.IRQ`` to claim a guest event when there is no host TRBE event.
KVM samples the saved IRQ bit before VGIC flush and after guest exit to update
the configured virtual PPI. Trapped and userspace writes only change the saved
status; the next vCPU run updates the PPI. Clearing the IRQ bit lowers the
virtual PPI at the next sample. Buffer registers, status, and filter state
must be migrated together with the other vCPU registers.
