use std::env;
use std::process::Command;
use std::thread;
use std::time::Duration;

use arch::{IRQ_BASE, IRQ_MAX, MMIO_MEM_START};
use crossbeam_channel::unbounded;
use hvf::HvfVcpu;
use utils::eventfd::EFD_NONBLOCK;
use utils::pollable_channel::pollable_channel;
use vm_memory::GuestAddress;

use super::device_manager::irq::IrqAllocator;
use super::vstate::VcpuEvent;
use super::waited_ctl::{WaitError, waited_ctl};
use super::*;

fn test_vmm(vm: Vm, arch_memory_info: ArchMemoryInfo, vcpus_handles: Vec<VcpuHandle>) -> Vmm {
    let (vm_ctl_tx, vm_ctl_rx) = pollable_channel().unwrap();
    let mut mmio_base = MMIO_MEM_START;
    Vmm {
        shm_manager: ShmManager::new(&arch_memory_info),
        guest_memory: GuestMemoryMmap::from_ranges(&[(GuestAddress(0x8000_0000), 0x1000)]).unwrap(),
        arch_memory_info,
        kernel_cmdline: KernelCmdline::new(0x1000),
        vcpus_handles,
        exit_evt: EventFd::new(EFD_NONBLOCK).unwrap(),
        reset_exit_code: None,
        vm,
        exit_observers: Vec::new(),
        exit_code: Arc::new(AtomicI32::new(i32::MAX)),
        mmio_device_manager: MMIODeviceManager::new(
            &mut mmio_base,
            IrqAllocator::new(IRQ_BASE, IRQ_MAX, &[]),
        ),
        vm_ctl_tx,
        vm_ctl_rx,
        paused: false,
        paused_at: unsafe { hvf::mach_absolute_time() },
        ram_in_blocks: false,
    }
}

fn check_terminal_responses(test_name: &str, control: VmCtl) {
    const CASE_ENV: &str = "LIBKRUN_TEST_VM_CONTROL_EXIT_CASE";
    let cases = [
        (Some(32), VcpuResponse::Reset, i32::MAX, 32),
        (None, VcpuResponse::Reset, i32::MAX, 0),
        (Some(32), VcpuResponse::Reset, 17, 17),
        (Some(32), VcpuResponse::Exited(1), i32::MAX, 1),
        (Some(32), VcpuResponse::Exited(1), 17, 17),
    ];

    let Ok(case) = env::var(CASE_ENV) else {
        for (index, (_, _, _, expected)) in cases.iter().enumerate() {
            let output = Command::new(env::current_exe().unwrap())
                .args(["--exact", test_name, "--nocapture"])
                .env(CASE_ENV, index.to_string())
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(*expected),
                "case {index}: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        }
        return;
    };
    let (reset_exit_code, response, init_exit_code, _) =
        cases.into_iter().nth(case.parse().unwrap()).unwrap();

    let mut arch_memory_info = ArchMemoryInfo::default();
    let vm = Vm::new(&mut arch_memory_info, false).unwrap();
    let (event_sender, event_receiver) = unbounded();
    let (response_sender, response_receiver) = unbounded();
    let (id_sender, id_receiver) = unbounded();
    let resume = matches!(control, VmCtl::Resume(_));
    let vcpu_thread = thread::spawn(move || {
        let vcpu = HvfVcpu::new(0, false).unwrap();
        id_sender.send(vcpu.id()).unwrap();
        match (resume, event_receiver.recv().unwrap()) {
            (false, VcpuEvent::Pause) | (true, VcpuEvent::Resume(_)) => {}
            (_, event) => panic!("unexpected control event: {event:?}"),
        }
        response_sender.send(response).unwrap();
        let _ = event_receiver.recv();
    });
    let handle = VcpuHandle::new(
        event_sender,
        response_receiver,
        id_receiver.recv().unwrap(),
        vcpu_thread,
    );
    let mut vmm = test_vmm(vm, arch_memory_info, vec![handle]);
    vmm.reset_exit_code = reset_exit_code;
    vmm.exit_code = Arc::new(AtomicI32::new(init_exit_code));
    vmm.paused = resume;

    match control {
        VmCtl::Pause(_) => vmm.pause().unwrap(),
        VmCtl::Resume(_) => vmm.resume().unwrap(),
    }
    panic!("VM control returned after a terminal vCPU response");
}

#[test]
fn test_pause_handles_terminal_responses() {
    check_terminal_responses(
        "vmm::tests::test_pause_handles_terminal_responses",
        VmCtl::Pause(waited_ctl().0),
    );
}

#[test]
fn test_resume_handles_terminal_responses() {
    check_terminal_responses(
        "vmm::tests::test_resume_handles_terminal_responses",
        VmCtl::Resume(waited_ctl().0),
    );
}

/// Run the calling test, `test_name`, in a process of its own: HVF allows one VM per process,
/// and other tests already need it. Returns whether this is that process.
fn in_own_process(test_name: &str) -> bool {
    const CHILD_ENV: &str = "LIBKRUN_TEST_OWN_PROCESS";
    if env::var_os(CHILD_ENV).is_some() {
        return true;
    }
    let output = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD_ENV, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}{stderr}");
    // A name that matches no test succeeds too.
    assert!(stdout.contains("1 passed"), "no test named {test_name}");
    false
}

#[test]
fn test_waited_requests_go_through_the_event_loop() {
    if !in_own_process("vmm::tests::test_waited_requests_go_through_the_event_loop") {
        return;
    }

    let mut arch_memory_info = ArchMemoryInfo::default();
    let vm = Vm::new(&mut arch_memory_info, false).unwrap();
    let (event_sender, event_receiver) = unbounded();
    let (response_sender, response_receiver) = unbounded();
    let (id_sender, id_receiver) = unbounded();
    // Answers one pause and one resume, then exits, so that the next pause fails.
    let vcpu_thread = thread::spawn(move || {
        let vcpu = HvfVcpu::new(0, false).unwrap();
        id_sender.send(vcpu.id()).unwrap();
        for event in event_receiver.iter().take(2) {
            let response = match event {
                VcpuEvent::Pause => VcpuResponse::Paused,
                VcpuEvent::Resume(_) => VcpuResponse::Resumed,
            };
            response_sender.send(response).unwrap();
        }
    });
    let hvf_id = id_receiver.recv().unwrap();
    let handle = VcpuHandle::new(event_sender, response_receiver, hvf_id, vcpu_thread);
    let vmm = Arc::new(Mutex::new(test_vmm(vm, arch_memory_info, vec![handle])));
    let vm_ctl_tx = vmm.lock().unwrap().vm_ctl_sender();
    let mut event_manager = EventManager::new().unwrap();
    event_manager.add_subscriber(vmm.clone()).unwrap();

    let mut request = |ctl: fn(WaitedCtl) -> VmCtl| {
        let (request, waiter) = waited_ctl();
        vm_ctl_tx.send(ctl(request)).unwrap();
        event_manager.run_with_timeout(10_000).unwrap();
        waiter.wait(Duration::ZERO)
    };
    assert_eq!(request(VmCtl::Pause), Ok(()));
    assert!(vmm.lock().unwrap().paused);
    assert_eq!(request(VmCtl::Resume), Ok(()));
    assert!(!vmm.lock().unwrap().paused);

    let result = request(VmCtl::Pause);
    assert!(matches!(result, Err(WaitError::Failed(_))), "{result:?}");
    assert!(!vmm.lock().unwrap().paused);
}
