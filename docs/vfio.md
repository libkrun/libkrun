# VFIO PCI assignment

On Linux/x86_64, libkrun can assign one host PCI function directly to a guest.

## Host setup

- Bind the function to `vfio-pci`. Its IOMMU group must be viable and support the VFIO type-1 IOMMU.
- Give the VMM access to `/dev/vfio/vfio` and `/dev/vfio/<group>`, and reserve the group for that VM.
- Set the VMM’s locked-memory limit high enough to pin all guest RAM for DMA.

VFIO may reset the function when the VMM opens or closes it. The caller handles recovery if the reset fails. See the [kernel VFIO documentation](https://kernel.org/doc/html/latest/driver-api/vfio.html).

## VM configuration

Use the in-kernel irqchip and omit devices that reclaim guest RAM, such as the balloon.

```rust
let mut devices = PciDeviceManager::new();
devices.add(VfioDevice::new("0000:03:00.0")?);
let vmm = VmmBuilder::new()
    .vcpus(2)?
    .ram_mib(1024)?
    .payload(payload)
    .acpi(true)?
    .devices(devices)
    .build()?;
vmm.run();
```

The C equivalents are `krun_vfio_device_new()` and `krun_pci_device_manager_add()`.

## Guest requirements

Enable `CONFIG_ACPI`, `CONFIG_PCI`, `CONFIG_PCI_MMCONFIG`, `CONFIG_PCI_MSI`, and `CONFIG_VIRTIO_PCI` in the guest kernel. Supply the device driver and firmware. The guest discovers the function at a PCI address assigned by libkrun.

The guest can use INTx, single-vector MSI, or MSI-X when the device supports them. VM creation fails if the full MSI-X table exceeds the available interrupt routes. Enabling MSI-X also requires enough host vectors for the full table. The guest has no access to the expansion ROM, function-level reset, or extended capabilities such as SR-IOV and resizable BARs.

A fatal VFIO device error or host release notification stops the VM with a nonzero exit status.
