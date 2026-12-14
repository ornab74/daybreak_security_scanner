/* Operator-owned L1/L2 control matrix for poc-671d7dd2921c42dc. */
static volatile int daybreak_rollback_nmi_count;

static void daybreak_rollback_nmi_handler(isr_regs_t *regs)
{
	daybreak_rollback_nmi_count++;
}

static void daybreak_rollback_guest(void)
{
	handle_irq(NMI_VECTOR, daybreak_rollback_nmi_handler);
	vmcall();
	vmcall();
}

static void daybreak_rollback_case(bool inject_nmi, bool fail_entry,
				   const char *name)
{
	struct vmentry_result result;
	u32 saved_intr_state, requested_intr_info;

	report_prefix_push(name);
	daybreak_rollback_nmi_count = 0;
	test_set_guest(daybreak_rollback_guest);
	enter_guest();
	report(vmcs_read(EXI_REASON) == VMX_VMCALL,
	       "L2 reached handler setup barrier");
	skip_exit_vmcall();

	saved_intr_state = vmcs_read(GUEST_INTR_STATE);
	requested_intr_info = inject_nmi ?
		INTR_INFO_VALID_MASK | INTR_TYPE_NMI_INTR | NMI_VECTOR : 0;
	vmcs_write(ENT_INTR_INFO, requested_intr_info);
	if (fail_entry) {
		/* STI and MOV-SS blocking cannot both describe one guest state. */
		vmcs_write(GUEST_INTR_STATE,
			   saved_intr_state | GUEST_INTR_STATE_STI |
			   GUEST_INTR_STATE_MOVSS);
		__enter_guest(ABORT_ON_EARLY_VMENTRY_FAIL, &result);
		report(result.exit_reason.failed_vmentry &&
		       result.exit_reason.basic == VMX_FAIL_STATE,
		       "invalid interruptibility rejected at VM-entry");
		report(vmcs_read(GUEST_INTR_STATE) ==
		       (saved_intr_state | GUEST_INTR_STATE_STI |
			GUEST_INTR_STATE_MOVSS),
		       "failed entry retained requested interruptibility");
		report(vmcs_read(ENT_INTR_INFO) == requested_intr_info,
		       "failed entry retained pending event request");
		vmcs_write(GUEST_INTR_STATE, saved_intr_state);
	}

	enter_guest();
	report(vmcs_read(EXI_REASON) == VMX_VMCALL,
	       "repaired entry reached completion barrier");
	report(daybreak_rollback_nmi_count == (inject_nmi ? 1 : 0),
	       "NMI delivered expected count (actual %d)",
	       daybreak_rollback_nmi_count);
	skip_exit_vmcall();
	enter_guest();
	report_prefix_pop();
}

static void daybreak_failed_entry_nmi_trigger(void)
{
	daybreak_rollback_case(true, true,
		"trigger invalid interruptibility plus pending NMI");
}

static void daybreak_failed_entry_nmi_control_no_event(void)
{
	daybreak_rollback_case(false, true,
		"control invalid interruptibility without pending NMI");
}

static void daybreak_failed_entry_nmi_control_valid_entry(void)
{
	daybreak_rollback_case(true, false,
		"control valid entry with pending NMI");
}
