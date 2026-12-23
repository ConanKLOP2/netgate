//! Which graphics backend draws the window: a light setup first, eframe's broad one if that fails.
//!
//! eframe's default starts the Vulkan, DX12 and OpenGL drivers of every GPU at once and lets the
//! allocator take large blocks, which costs a small window that stays open all day hundreds of
//! megabytes. The PANIC button lives in this window, so whatever the light setup cannot open is
//! tried once more with the broad one.

use eframe::egui_wgpu::{WgpuSetup, WgpuSetupCreateNew};
use eframe::wgpu::{Backends, DeviceDescriptor, MemoryHints, PowerPreference};
use eframe::{SurfaceConfig, WgpuConfiguration};
use std::cell::Cell;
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

/// Runs the window with [`options`] and, when that fails before the app exists, once more with
/// [`fallback`]. `start` sets the flag when it creates the app: a later error is a real one, and
/// a second window with a fresh state would only hide it.
pub fn run<E>(
    mut start: impl FnMut(WgpuConfiguration, &Cell<bool>) -> Result<(), E>,
) -> Result<(), E> {
    let created = Cell::new(false);
    match start(options(), &created) {
        Err(_) if !created.get() => start(fallback(), &created),
        done => done,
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
        }
        let broad = fallback();
        let broad = setup(&broad);
        assert!(broad
            .instance_descriptor
            .backends
            .contains(Backends::DX12 | Backends::VULKAN | Backends::GL));
        assert_eq!(broad.power_preference, PowerPreference::HighPerformance);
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
}
