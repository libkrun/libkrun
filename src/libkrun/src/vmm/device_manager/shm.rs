use std::collections::BTreeMap;
use std::sync::Arc;

use arch::ArchMemoryInfo;
use vm_memory::mmap::FromRangesError;
use vm_memory::region::GuestRegionCollectionError;
use vm_memory::{GuestAddress, GuestMemoryMmap, GuestRegionMmap};

#[allow(unused)]
#[derive(Debug)]
pub enum Error {
    #[cfg(feature = "gpu")]
    DuplicatedGpuRegion,
    OutOfSpace,
    Mapping(FromRangesError),
}

pub struct ShmManager {
    #[allow(unused)]
    next_guest_addr: u64,
    #[allow(unused)]
    page_size: usize,
    fs_regions: BTreeMap<usize, Arc<GuestRegionMmap>>,
    gpu_region: Option<Arc<GuestRegionMmap>>,
    #[cfg(feature = "vhost-user")]
    vhost_user_regions: BTreeMap<usize, Arc<GuestRegionMmap>>,
}

impl ShmManager {
    pub fn new(info: &ArchMemoryInfo) -> ShmManager {
        Self {
            next_guest_addr: info.shm_start_addr,
            page_size: info.page_size,
            fs_regions: BTreeMap::new(),
            gpu_region: None,
            #[cfg(feature = "vhost-user")]
            vhost_user_regions: BTreeMap::new(),
        }
    }

    pub fn regions(&self) -> impl Iterator<Item = &Arc<GuestRegionMmap>> {
        let regions = self.fs_regions.values().chain(&self.gpu_region);
        #[cfg(feature = "vhost-user")]
        let regions = regions.chain(self.vhost_user_regions.values());
        regions
    }

    pub fn hypervisor_memory(
        &self,
        ram: &GuestMemoryMmap,
    ) -> Result<GuestMemoryMmap, GuestRegionCollectionError> {
        self.regions().try_fold(ram.clone(), |mem, region| {
            mem.insert_region(Arc::clone(region))
        })
    }

    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    pub fn fs_region(&self, index: usize) -> Option<&Arc<GuestRegionMmap>> {
        self.fs_regions.get(&index)
    }

    #[cfg(feature = "gpu")]
    pub fn gpu_region(&self) -> Option<&Arc<GuestRegionMmap>> {
        self.gpu_region.as_ref()
    }

    #[allow(unused)]
    fn create_region(&mut self, size: usize) -> Result<Arc<GuestRegionMmap>, Error> {
        let size = size
            .checked_next_multiple_of(self.page_size)
            .ok_or(Error::OutOfSpace)?;
        let next_guest_addr = self
            .next_guest_addr
            .checked_add(size as u64)
            .ok_or(Error::OutOfSpace)?;
        let region = GuestRegionMmap::from_range(GuestAddress(self.next_guest_addr), size, None)
            .map_err(Error::Mapping)?;
        self.next_guest_addr = next_guest_addr;
        Ok(Arc::new(region))
    }

    #[cfg(feature = "gpu")]
    pub fn create_gpu_region(&mut self, size: usize) -> Result<(), Error> {
        if self.gpu_region.is_some() {
            Err(Error::DuplicatedGpuRegion)
        } else {
            self.gpu_region = Some(self.create_region(size)?);
            Ok(())
        }
    }

    #[cfg(not(feature = "tee"))]
    pub fn create_fs_region(&mut self, index: usize, size: usize) -> Result<(), Error> {
        let region = self.create_region(size)?;
        self.fs_regions.insert(index, region);
        Ok(())
    }

    #[cfg(feature = "vhost-user")]
    pub fn create_vhost_user_region(&mut self, index: usize, size: usize) -> Result<(), Error> {
        let region = self.create_region(size)?;
        self.vhost_user_regions.insert(index, region);
        Ok(())
    }

    #[cfg(feature = "vhost-user")]
    pub fn vhost_user_region(&self, index: usize) -> Option<&Arc<GuestRegionMmap>> {
        self.vhost_user_regions.get(&index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_region_rejects_an_overflowing_guest_address() {
        let info = ArchMemoryInfo {
            shm_start_addr: u64::MAX - 0xfff,
            page_size: 0x1000,
            ..Default::default()
        };
        let mut shm = ShmManager::new(&info);

        assert!(matches!(shm.create_region(1), Err(Error::OutOfSpace)));
        assert_eq!(shm.next_guest_addr, info.shm_start_addr);
    }
}
