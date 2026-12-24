use std::env;
use std::process::Command;
use std::thread;

use arch::{IRQ_BASE, IRQ_MAX, MMIO_MEM_START};
use crossbeam_channel::{Receiver, unbounded};
use hvf::HvfVcpu;
use utils::eventfd::EFD_NONBLOCK;
use utils::pollable_channel::pollable_channel;
use vm_memory::GuestAddress;

use super::device_manager::irq::IrqAllocator;
use super::vstate::VcpuEvent;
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
    let resume = matches!(control, VmCtl::Resume);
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
        VmCtl::Pause => vmm.pause().unwrap(),
        VmCtl::Resume => vmm.resume().unwrap(),
    }
    panic!("VM control returned after a terminal vCPU response");
}

#[test]
fn test_pause_handles_terminal_responses() {
    check_terminal_responses(
        "vmm::tests::test_pause_handles_terminal_responses",
        VmCtl::Pause,
    );
}

#[test]
fn test_resume_handles_terminal_responses() {
    check_terminal_responses(
        "vmm::tests::test_resume_handles_terminal_responses",
        VmCtl::Resume,
    );
}

/// Start a vCPU thread that answers events like a real one, but only while `gate` is
/// unlocked. The events it answered are sent to the returned receiver.
fn gated_vcpu(id: u64, gate: Arc<Mutex<()>>) -> (VcpuHandle, Receiver<VcpuEvent>) {
    let (event_sender, event_receiver) = unbounded();
    let (response_sender, response_receiver) = unbounded();
    let (id_sender, id_receiver) = unbounded();
    let (answered_sender, answered_receiver) = unbounded();
    let vcpu_thread = thread::spawn(move || {
        let vcpu = HvfVcpu::new(id, false).unwrap();
        id_sender.send(vcpu.id()).unwrap();
        for event in event_receiver {
            drop(gate.lock().unwrap());
            let response = match event {
                VcpuEvent::Pause => VcpuResponse::Paused,
                VcpuEvent::Resume(_) => VcpuResponse::Resumed,
            };
            answered_sender.send(event).unwrap();
            response_sender.send(response).unwrap();
        }
    });
    let hvf_id = id_receiver.recv().unwrap();
    let handle = VcpuHandle::new(event_sender, response_receiver, hvf_id, vcpu_thread);
    (handle, answered_receiver)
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
fn test_pause_and_resume_recover_from_a_stuck_vcpu() {
    if !in_own_process("vmm::tests::test_pause_and_resume_recover_from_a_stuck_vcpu") {
        return;
    }

    let mut arch_memory_info = ArchMemoryInfo::default();
    let vm = Vm::new(&mut arch_memory_info, false).unwrap();
    let gate = Arc::new(Mutex::new(()));
    let (healthy, healthy_events) = gated_vcpu(0, Arc::new(Mutex::new(())));
    let (stuck, stuck_events) = gated_vcpu(1, gate.clone());
    let mut vmm = test_vmm(vm, arch_memory_info, vec![healthy, stuck]);

    // A failure makes the event loop take its next turn before the next request.
    let mut event_manager = EventManager::new().unwrap();
    let event = EpollEvent::new(EventSet::IN, vmm.vm_ctl_rx.as_raw_fd() as u64);
    for _ in 0..2 {
        vmm.vm_ctl_tx.send(VmCtl::Pause).unwrap();
    }

    let guard = gate.lock().unwrap();
    vmm.process(&event, &mut event_manager);
    assert!(!vmm.paused);
    assert_eq!(vmm.vm_ctl_rx.len(), 1);
    drop(guard);

    vmm.process(&event, &mut event_manager);
    assert!(vmm.paused);

    let guard = gate.lock().unwrap();
    vmm.resume().unwrap_err();
    assert!(!vmm.paused);
    drop(guard);

    vmm.pause().unwrap();
    vmm.resume().unwrap();

    for events in [healthy_events, stuck_events] {
        let events: Vec<_> = events.try_iter().collect();
        assert!(
            matches!(
                events[..],
                [
                    VcpuEvent::Pause,
                    VcpuEvent::Resume(0),
                    VcpuEvent::Pause,
                    VcpuEvent::Resume(_),
                    VcpuEvent::Pause,
                    VcpuEvent::Resume(_),
                ]
            ),
            "{events:?}"
        );
    }
}

#[test]
fn test_retried_resume_waits_for_a_stuck_vcpu() {
    if !in_own_process("vmm::tests::test_retried_resume_waits_for_a_stuck_vcpu") {
        return;
    }

    let mut arch_memory_info = ArchMemoryInfo::default();
    let vm = Vm::new(&mut arch_memory_info, false).unwrap();
    let gate = Arc::new(Mutex::new(()));
    let (healthy, healthy_events) = gated_vcpu(0, Arc::new(Mutex::new(())));
    let (stuck, stuck_events) = gated_vcpu(1, gate.clone());
    let mut vmm = test_vmm(vm, arch_memory_info, vec![healthy, stuck]);

    vmm.pause().unwrap();
    let guard = gate.lock().unwrap();
    vmm.resume().unwrap_err();
    drop(guard);
    vmm.resume().unwrap();
    assert!(vmm.vcpus_handles.iter().all(|h| !h.owes_response()));

    // A failed pause leaves the VM running too, but only once every vCPU got to undo it.
    let guard = gate.lock().unwrap();
    vmm.pause().unwrap_err();
    vmm.resume().unwrap_err();
    drop(guard);
    vmm.resume().unwrap();
    assert!(vmm.vcpus_handles.iter().all(|h| !h.owes_response()));

    // Retries wait for the responses owed rather than ask again.
    for events in [healthy_events, stuck_events] {
        let events: Vec<_> = events.try_iter().collect();
        assert!(
            matches!(
                events[..],
                [
                    VcpuEvent::Pause,
                    VcpuEvent::Resume(_),
                    VcpuEvent::Pause,
                    VcpuEvent::Resume(0),
                ]
            ),
            "{events:?}"
        );
    }
}
