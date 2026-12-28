//! Lifting of machine code into a C `IRSB` through libpyvex's `vex_lift`, without building a pyvex `IRSB`.

use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;

use crate::ailment::vex_ffi::{self, IRSB};

/// Options of a lift. The defaults are the defaults of `pyvex.lift`.
pub struct LiftOptions {
    pub opt_level: i32,
    pub traceflags: i32,
    pub strict_block_end: bool,
    pub collect_data_refs: bool,
    pub load_from_ro_regions: bool,
    pub const_prop: bool,
    pub cross_insn_opt: bool,
    pub max_inst: u32,
    pub max_bytes: Option<u32>,
    pub bytes_offset: u32,
}

/// A C `IRSB` that libVEX owns. The `IRSB` is only valid until the next lift.
pub struct LiftedBlock {
    pub irsb: *mut IRSB,
    pub size: i64,
    _padded: Option<Vec<u8>>,
}

/// The guest architecture of a lift.
pub struct LiftTarget {
    guest: u32,
    archinfo: vex_ffi::VexArchInfo,
    lift: vex_ffi::VexLiftFn,
}

impl LiftTarget {
    pub fn new(py: Python<'_>, arch: &Bound<'_, PyAny>) -> PyResult<Self> {
        vex_ffi::init_symbols(py);
        let lift = vex_ffi::vex_lift_fn().ok_or_else(|| {
            PyRuntimeError::new_err("libpyvex `vex_lift` symbol not found (is pyvex imported?)")
        })?;
        let vex_arch_name: String = arch.getattr("vex_arch")?.extract()?;
        let guest = vex_arch_int(&vex_arch_name)
            .ok_or_else(|| PyValueError::new_err(format!("unsupported VexArch {vex_arch_name}")))?;
        Ok(Self {
            guest,
            archinfo: build_archinfo(arch)?,
            lift,
        })
    }

    /// Lift the code at `data_ptr + options.bytes_offset` as a block at `addr`.
    ///
    /// # Safety
    ///
    /// `data_ptr` must point to `data_len` readable bytes. The caller must hold the GIL from this call until
    /// it has finished reading the returned `IRSB`, and must not start another lift in between.
    pub unsafe fn lift(
        &self,
        addr: u64,
        data_ptr: *const u8,
        data_len: usize,
        options: &LiftOptions,
    ) -> PyResult<LiftedBlock> {
        let lift = self.lift;
        if data_ptr.is_null() || data_len == 0 {
            return Err(PyValueError::new_err("empty data buffer"));
        }

        // Mirror pyvex.lift defaults.
        let mut opt_level = options.opt_level;
        let mut allow_arch_optimizations = true;
        if opt_level < 0 {
            allow_arch_optimizations = false;
            opt_level = 0;
        }
        let data_len_u32 = data_len.min(u32::MAX as usize) as u32;
        let mut mb = options.max_bytes.unwrap_or(data_len_u32).min(data_len_u32);
        if mb > 5000 {
            mb = 5000;
        }
        let max_inst = options.max_inst.min(99);
        let px_control: u32 = if options.cross_insn_opt { 0x702 } else { 0x705 };

        if (options.bytes_offset as usize) >= data_len {
            return Err(PyValueError::new_err("bytes_offset past end of data"));
        }

        // libVEX decoders may read the full length of an instruction that
        // *starts* inside the [bytes_offset, bytes_offset + mb) window -- i.e.
        // a few bytes past `mb`, and past the end of the caller's buffer when
        // the window ends at (or near) it. pyvex guards its Python path by
        // lifting from a copy padded with 8 NUL bytes; mirror that here, but
        // only when the window actually ends within 8 bytes of the buffer end
        // so the common case stays zero-copy.
        let window_end = options.bytes_offset as usize + mb as usize;
        let padded: Option<Vec<u8>>;
        let lift_base: *const u8 = if window_end + 8 <= data_len {
            padded = None;
            data_ptr
        } else {
            let mut v = Vec::with_capacity(data_len + 8);
            v.extend_from_slice(unsafe { std::slice::from_raw_parts(data_ptr, data_len) });
            v.extend_from_slice(&[0u8; 8]);
            let p = v.as_ptr();
            padded = Some(v);
            p
        };
        let insn_start = unsafe { lift_base.add(options.bytes_offset as usize) };

        // SAFETY: GIL is held for the whole call; we read the result before any
        // other lift can run. libVEX's `_lift_r`/arena stay valid until then.
        let lift_r = unsafe {
            lift(
                self.guest,
                self.archinfo,
                insn_start,
                addr,
                max_inst,
                mb,
                opt_level,
                options.traceflags,
                if allow_arch_optimizations { 1 } else { 0 },
                if options.strict_block_end { 1 } else { 0 },
                if options.collect_data_refs { 1 } else { 0 },
                if options.load_from_ro_regions { 1 } else { 0 },
                if options.const_prop { 1 } else { 0 },
                px_control,
                options.bytes_offset,
            )
        };
        if lift_r.is_null() {
            return Err(PyRuntimeError::new_err("libvex: vex_lift returned NULL"));
        }
        let (irsb, size) = unsafe { ((*lift_r).irsb, (*lift_r).size as i64) };
        if irsb.is_null() || size == 0 {
            return Err(PyRuntimeError::new_err(
                "libvex: could not decode any instructions",
            ));
        }
        Ok(LiftedBlock {
            irsb,
            size,
            _padded: padded,
        })
    }
}

pub(crate) fn vex_arch_int(name: &str) -> Option<u32> {
    Some(match name {
        "VexArchX86" => 0x401,
        "VexArchAMD64" => 0x402,
        "VexArchARM" => 0x403,
        "VexArchARM64" => 0x404,
        "VexArchPPC32" => 0x405,
        "VexArchPPC64" => 0x406,
        "VexArchS390X" => 0x407,
        "VexArchMIPS32" => 0x408,
        "VexArchMIPS64" => 0x409,
        "VexArchTILEGX" => 0x40A,
        "VexArchRISCV64" => 0x40B,
        _ => return None,
    })
}

fn build_archinfo(arch: &Bound<'_, PyAny>) -> PyResult<vex_ffi::VexArchInfo> {
    let vai = arch.getattr("vex_archinfo")?;
    let geti =
        |k: &str| -> PyResult<i64> { Ok(vai.get_item(k)?.extract::<Option<i64>>()?.unwrap_or(0)) };
    Ok(vex_ffi::VexArchInfo {
        hwcaps: geti("hwcaps")? as u32,
        endness: geti("endness")? as std::ffi::c_int,
        hwcache_info: vex_ffi::VexCacheInfo {
            num_levels: 0,
            num_caches: 0,
            caches: std::ptr::null_mut(),
            icaches_maintain_coherence: 1,
        },
        ppc_icache_line_sz_b: geti("ppc_icache_line_szB").unwrap_or(0) as std::ffi::c_int,
        ppc_dcbz_sz_b: geti("ppc_dcbz_szB").unwrap_or(0) as u32,
        ppc_scv_supported: geti("ppc_scv_supported").unwrap_or(0) as u8,
        ppc_dcbzl_sz_b: geti("ppc_dcbzl_szB").unwrap_or(0) as u32,
        arm64_d_min_line_lg2_sz_b: geti("arm64_dMinLine_lg2_szB").unwrap_or(0) as u32,
        arm64_i_min_line_lg2_sz_b: geti("arm64_iMinLine_lg2_szB").unwrap_or(0) as u32,
        arm64_cache_block_size: geti("arm64_cache_block_size").unwrap_or(0) as u8,
        arm64_requires_fallback_llsc: geti("arm64_requires_fallback_LLSC").unwrap_or(0) as u8,
        // cr0 == 0 means real mode to the x86 lifter, so a missing key must
        // fall back to libVEX's protected-mode default, not to zero.
        x86_cr0: match geti("x86_cr0") {
            Ok(0) | Err(_) => 0xFFFF_FFFF,
            Ok(v) => v as u32,
        },
    })
}
