/// Optional pass timings, written to stderr when `VELK_TIMING` is set.
#[cfg(feature = "timing")]
pub struct Timer {
    name: &'static str,
    start: Option<std::time::Instant>,
}

#[cfg(feature = "timing")]
impl Timer {
    pub fn new(name: &'static str) -> Self {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let enabled = *ENABLED.get_or_init(|| std::env::var_os("VELK_TIMING").is_some());
        Self {
            name,
            start: enabled.then(std::time::Instant::now),
        }
    }
}

#[cfg(feature = "timing")]
impl Drop for Timer {
    fn drop(&mut self) {
        if let Some(start) = self.start {
            eprintln!("timing\t{}\t{}", self.name, start.elapsed().as_nanos());
        }
    }
}

/// Without the `timing` feature a timer is nothing.
#[cfg(not(feature = "timing"))]
pub struct Timer;

#[cfg(not(feature = "timing"))]
impl Timer {
    #[inline]
    pub fn new(_: &'static str) -> Self {
        Self
    }
}

#[macro_export]
macro_rules! scope {
    ($name:expr) => {
        let _timer = $crate::timing::Timer::new($name);
    };
}

pub use scope;
