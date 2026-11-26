/// The default granularity of [`WorkerMessage::ReclaimMemory`] in guest physical addresses: the
/// VMM replaces whole blocks only, and the balloon only asks for ranges of whole blocks. It's the
/// size of the blocks that Linux reports by default.
#[cfg(target_os = "macos")]
pub const RECLAIM_BLOCK_SIZE: u64 = 2 << 20;

#[derive(Debug)]
pub struct MemoryProperties {
    pub gpa: u64,
    pub size: u64,
    pub private: bool,
}

#[derive(Debug)]
pub enum WorkerMessage {
    #[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
    GsiRoute(
        crossbeam_channel::Sender<bool>,
        Vec<kvm_bindings::kvm_irq_routing_entry>,
    ),
    #[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
    IrqLine(crossbeam_channel::Sender<bool>, u32, bool),
    /// Maps host memory into the guest: host address, guest address, length, and whether the
    /// guest may write to it.
    #[cfg(target_os = "macos")]
    GpuAddMapping(crossbeam_channel::Sender<bool>, u64, u64, u64, bool),
    #[cfg(target_os = "macos")]
    GpuRemoveMapping(crossbeam_channel::Sender<bool>, u64, u64),
    /// Gives the host pages backing a range of guest RAM back to the system; the range reads
    /// as zeroes afterwards. Replies whether they were given back. The range is made of whole
    /// blocks of the size that guest RAM is mapped in, or the VMM leaves it as it is.
    #[cfg(target_os = "macos")]
    ReclaimMemory(crossbeam_channel::Sender<bool>, u64, u64),
    #[cfg(not(target_os = "windows"))]
    ConvertMemory(crossbeam_channel::Sender<bool>, MemoryProperties),
}
