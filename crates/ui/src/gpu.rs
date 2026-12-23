//! Which graphics backend draws the window: a light setup first, eframe's broad one if that fails.
//!
//! eframe's default starts the Vulkan, DX12 and OpenGL drivers of every GPU at once and lets the
//! allocator take large blocks, which costs a small window that stays open all day hundreds of
//! megabytes. The PANIC button lives in this window, so a light start that ends before the app
//! exists, with an error or with a panic, is tried once more with the broad setup. What that cannot
//! save: a driver that kills the process or hangs, and a failure once the app exists.

use eframe::egui_wgpu::{WgpuSetup, WgpuSetupCreateNew};
use eframe::wgpu::{Backends, DeviceDescriptor, DeviceType, MemoryHints, PowerPreference};
use eframe::{SurfaceConfig, WgpuConfiguration};
use std::cell::Cell;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::Arc;

/// The light setup: DX12 only, the GPU that saves power, small allocator blocks.
/// `WGPU_BACKEND` and `WGPU_POWER_PREF` still override it.
pub fn options() -> WgpuConfiguration {
    let mut setup = WgpuSetupCreateNew::without_display_handle();
    let backends = Backends::from_env();
    setup.power_preference = power(
        backends.is_some(),
        PowerPreference::from_env(),
        setup.power_preference,
    );
    setup.instance_descriptor.backends = backends.unwrap_or(Backends::DX12);
    if backends.is_none() {
        // DX12 always offers Windows' software renderer. On a PC whose GPU has no DX12 it would be
        // the only choice and start without an error, although the broad setup may find the GPU.
        let wanted = setup.power_preference;
        setup.native_adapter_selector = Some(Arc::new(move |adapters, surface| {
            let kinds: Vec<_> = adapters
                .iter()
                .map(|a| {
                    let usable = surface.is_none_or(|s| a.is_surface_supported(s));
                    (a.get_info().device_type, usable)
                })
                .collect();
            choose(&kinds, wanted)
                .and_then(|i| adapters.get(i).cloned())
                .ok_or_else(|| "no hardware adapter for DX12".to_string())
        }));
    }
    // Only the hint changes; the limits stay those of egui-wgpu (textures up to 8192).
    let base = Arc::clone(&setup.device_descriptor);
    setup.device_descriptor = Arc::new(move |adapter| DeviceDescriptor {
        memory_hints: MemoryHints::MemoryUsage,
        ..base(adapter)
    });
    configuration(setup)
}

/// What eframe does by default, whatever the environment says.
fn fallback() -> WgpuConfiguration {
    let mut setup = WgpuSetupCreateNew::without_display_handle();
    setup.instance_descriptor.backends = Backends::PRIMARY | Backends::GL;
    setup.power_preference = PowerPreference::HighPerformance;
    configuration(setup)
}

fn configuration(setup: WgpuSetupCreateNew) -> WgpuConfiguration {
    WgpuConfiguration {
        wgpu_setup: WgpuSetup::CreateNew(setup),
        surface: SurfaceConfig::LOW_LATENCY,
        ..Default::default()
    }
}

/// The low-power GPU is only our choice together with DX12: with a backend picked by the user,
/// egui-wgpu's own default stays (low power crashed in the Vulkan driver of an Intel GPU).
fn power(
    backend_chosen: bool,
    wanted: Option<PowerPreference>,
    stock: PowerPreference,
) -> PowerPreference {
    if backend_chosen {
        stock
    } else {
        wanted.unwrap_or(PowerPreference::LowPower)
    }
}

/// The place of the GPU to draw with among `adapters` (kind, can draw to the window): never a
/// software one, otherwise in wgpu's own order for `wanted`, the first of equals.
fn choose(adapters: &[(DeviceType, bool)], wanted: PowerPreference) -> Option<usize> {
    let order = |kind| match (wanted, kind) {
        (PowerPreference::None, _) => 0,
        (PowerPreference::LowPower, DeviceType::IntegratedGpu)
        | (PowerPreference::HighPerformance, DeviceType::DiscreteGpu) => 1,
        (_, DeviceType::IntegratedGpu | DeviceType::DiscreteGpu) => 2,
        _ => 3,
    };
    adapters
        .iter()
        .enumerate()
        .filter(|(_, (kind, usable))| *usable && *kind != DeviceType::Cpu)
        .min_by_key(|(_, (kind, _))| order(*kind))
        .map(|(i, _)| i)
}

/// Runs the window with [`options`] and, when that fails before the app exists, once more with
/// [`fallback`]. `start` sets the flag when it creates the app: a later failure is a real one, and
/// a second window with a fresh state would only hide it.
///
/// A panic counts as a failure: wgpu reports a swap chain or a pipeline that cannot be made that
/// way. winit resets its event loop before it passes the panic on, so the loop can run again.
pub fn run<E>(
    mut start: impl FnMut(WgpuConfiguration, &Cell<bool>) -> Result<(), E>,
) -> Result<(), E> {
    let created = Cell::new(false);
    // Unwind safe: the only state that both starts share is the flag.
    let first = catch_unwind(AssertUnwindSafe(|| start(options(), &created)));
    match first {
        Ok(Err(_)) | Err(_) if !created.get() => start(fallback(), &created),
        Ok(done) => done,
        Err(panic) => resume_unwind(panic),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(c: &WgpuConfiguration) -> &WgpuSetupCreateNew {
        match &c.wgpu_setup {
            WgpuSetup::CreateNew(s) => s,
            WgpuSetup::Existing(_) => panic!("not a new setup"),
        }
    }

    #[test]
    fn low_power_goes_only_with_our_own_backend() {
        use PowerPreference::{HighPerformance, LowPower};
        assert_eq!(power(false, None, HighPerformance), LowPower);
        assert_eq!(
            power(false, Some(HighPerformance), HighPerformance),
            HighPerformance
        );
        assert_eq!(power(true, None, HighPerformance), HighPerformance);
        // egui-wgpu has already read the variable into its default.
        assert_eq!(power(true, Some(LowPower), LowPower), LowPower);
    }

    #[test]
    fn the_light_setup_starts_one_backend_and_the_fallback_all() {
        if Backends::from_env().is_none() {
            let light = options();
            assert_eq!(setup(&light).instance_descriptor.backends, Backends::DX12);
            assert!(setup(&light).native_adapter_selector.is_some());
        }
        let broad = fallback();
        let broad = setup(&broad);
        assert!(broad
            .instance_descriptor
            .backends
            .contains(Backends::DX12 | Backends::VULKAN | Backends::GL));
        assert_eq!(broad.power_preference, PowerPreference::HighPerformance);
        // Without a GPU the broad setup has to end on the software renderer.
        assert!(broad.native_adapter_selector.is_none());
    }

    #[test]
    fn the_light_setup_never_takes_a_software_renderer() {
        use DeviceType::{Cpu, DiscreteGpu, IntegratedGpu, Other};
        use PowerPreference::{HighPerformance, LowPower, None as Any};
        for wanted in [LowPower, HighPerformance, Any] {
            assert_eq!(choose(&[], wanted), None);
            assert_eq!(choose(&[(Cpu, true)], wanted), None);
            assert_eq!(choose(&[(Cpu, true), (DiscreteGpu, false)], wanted), None);
            assert_eq!(choose(&[(Cpu, true), (DiscreteGpu, true)], wanted), Some(1));
            assert_eq!(choose(&[(Cpu, true), (Other, true)], wanted), Some(1));
        }
        let both = [(DiscreteGpu, true), (IntegratedGpu, true), (Cpu, true)];
        assert_eq!(choose(&both, LowPower), Some(1));
        assert_eq!(choose(&both, HighPerformance), Some(0));
        assert_eq!(choose(&both, Any), Some(0));
        let twins = [(Other, true), (DiscreteGpu, true), (DiscreteGpu, true)];
        assert_eq!(choose(&twins, LowPower), Some(1), "the first of equals");
    }

    /// The backends of each start, for a start that behaves as `f` says for the nth one.
    fn starts(
        f: impl Fn(usize, &Cell<bool>) -> Result<(), usize>,
    ) -> (Vec<Backends>, Result<(), usize>) {
        let mut seen = Vec::new();
        let done = run(|c, created| {
            seen.push(setup(&c).instance_descriptor.backends);
            f(seen.len(), created)
        });
        (seen, done)
    }

    #[test]
    fn only_a_start_without_an_app_is_tried_once_more() {
        let (seen, done) = starts(|_, _| Ok(()));
        assert_eq!((seen.len(), done), (1, Ok(())));

        let (seen, done) = starts(|n, _| if n == 1 { Err(n) } else { Ok(()) });
        assert_eq!((seen.len(), done), (2, Ok(())));
        assert_eq!(seen[1], Backends::PRIMARY | Backends::GL);

        let (seen, done) = starts(|n, _| Err(n));
        assert_eq!((seen.len(), done), (2, Err(2)), "no third try");

        let (seen, done) = starts(|n, created| {
            created.set(true);
            Err(n)
        });
        assert_eq!((seen.len(), done), (1, Err(1)), "the app was there");
    }

    #[test]
    fn a_panic_before_the_app_is_tried_once_more_and_a_later_one_is_passed_on() {
        // `resume_unwind` panics without the message of the panic hook.
        let (seen, done) = starts(|n, _| {
            if n == 1 {
                resume_unwind(Box::new("wgpu"));
            }
            Ok(())
        });
        assert_eq!((seen.len(), done), (2, Ok(())));
        assert_eq!(seen[1], Backends::PRIMARY | Backends::GL);

        for (app, tries) in [(true, 1), (false, 2)] {
            let count = Cell::new(0);
            let passed = catch_unwind(AssertUnwindSafe(|| {
                starts(|n, created| {
                    count.set(n);
                    created.set(app);
                    resume_unwind(Box::new(n))
                })
            }));
            let payload = passed.expect_err("the last panic goes on");
            assert_eq!(payload.downcast_ref::<usize>(), Some(&tries));
            assert_eq!(count.get(), tries);
        }
    }
}
