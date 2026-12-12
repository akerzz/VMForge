//! Application preferences (UI look, language, power/renderer mode), persisted as TOML in
//! `$XDG_CONFIG_HOME/vmforge/prefs.toml` (fallback `~/.config/vmforge/prefs.toml`).
//!
//! Missing or unknown fields fall back to defaults, so old/new files always load. Writes are
//! atomic (temp file in the same directory + rename).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    Ru,
    En,
}

/// Requested renderer. `Auto` tries the GPU (FemtoVG/OpenGL) and falls back to software.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Renderer {
    #[default]
    Auto,
    Gpu,
    Software,
}

impl Renderer {
    pub fn index(self) -> i32 {
        match self {
            Renderer::Auto => 0,
            Renderer::Gpu => 1,
            Renderer::Software => 2,
        }
    }
    pub fn from_index(i: i32) -> Self {
        match i {
            1 => Renderer::Gpu,
            2 => Renderer::Software,
            _ => Renderer::Auto,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    pub theme: Theme,
    pub accent: u32,
    pub language: Lang,
    pub low_power: bool,
    pub renderer: Renderer,
    /// Why the GPU renderer failed last time (set by the automatic fallback). While set,
    /// `renderer = "auto"` starts straight in software mode; choosing a renderer clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_error: Option<String>,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            theme: Theme::Dark,
            accent: 0,
            language: Lang::Ru,
            low_power: false,
            renderer: Renderer::Auto,
            gpu_error: None,
        }
    }
}

/// UI refresh cadence, relaxed in low-power mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Intervals {
    /// Telemetry sampling / sparklines.
    pub telemetry: Duration,
    /// VM run-state polling (QMP).
    pub poll: Duration,
    /// Suggested VNC frame delivery interval (frame-rate cap).
    pub vnc_frame: Duration,
}

impl Prefs {
    pub fn intervals(&self) -> Intervals {
        intervals(self.low_power)
    }
}

pub fn intervals(low_power: bool) -> Intervals {
    if low_power {
        Intervals {
            telemetry: Duration::from_secs(3),
            poll: Duration::from_secs(3),
            vnc_frame: Duration::from_millis(50), // ~20 fps
        }
    } else {
        Intervals {
            telemetry: Duration::from_secs(1),
            poll: Duration::from_secs(1),
            vnc_frame: Duration::from_millis(16), // ~60 fps
        }
    }
}

pub fn config_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| {
            std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".")).join(".config")
        });
    base.join("vmforge")
}

pub fn path() -> PathBuf {
    config_dir().join("prefs.toml")
}

/// Loads preferences; a missing or unreadable file yields defaults (a parse error is logged).
pub fn load() -> Prefs {
    load_from(&path())
}

pub fn load_from(p: &Path) -> Prefs {
    match std::fs::read_to_string(p) {
        Ok(s) => parse(&s).unwrap_or_else(|e| {
            eprintln!("vmforge: ignoring broken {}: {e}", p.display());
            Prefs::default()
        }),
        Err(_) => Prefs::default(),
    }
}

pub fn parse(s: &str) -> Result<Prefs, toml::de::Error> {
    toml::from_str(s)
}

pub fn save(p: &Prefs) -> std::io::Result<()> {
    save_to(p, &path())
}

pub fn save_to(prefs: &Prefs, p: &Path) -> std::io::Result<()> {
    let dir = p.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let text = toml::to_string_pretty(prefs).map_err(std::io::Error::other)?;
    let tmp = dir.join(format!(".prefs.toml.{}.tmp", std::process::id()));
    let res = (|| {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, p)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_default() {
        let p = parse("low_power = true\n").unwrap();
        assert!(p.low_power);
        assert_eq!(p.renderer, Renderer::Auto);
        assert_eq!(p.theme, Theme::Dark);
        assert_eq!(p.language, Lang::Ru);
        assert_eq!(parse("").unwrap(), Prefs::default());
        // unknown keys are tolerated
        assert!(parse("future_knob = 3\nrenderer = \"software\"").unwrap().renderer == Renderer::Software);
    }

    #[test]
    fn roundtrip_atomic() {
        let dir = std::env::temp_dir().join(format!("vmforge-prefs-test-{}", std::process::id()));
        let file = dir.join("vmforge").join("prefs.toml");
        let p = Prefs {
            theme: Theme::Light,
            accent: 3,
            language: Lang::En,
            low_power: true,
            renderer: Renderer::Gpu,
            gpu_error: Some("no EGL".into()),
        };
        save_to(&p, &file).unwrap();
        assert_eq!(load_from(&file), p);
        let left: Vec<_> = std::fs::read_dir(file.parent().unwrap()).unwrap().collect();
        assert_eq!(left.len(), 1, "temp file left behind");
        std::fs::write(&file, "theme = 42").unwrap();
        assert_eq!(load_from(&file), Prefs::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn renderer_index_roundtrip() {
        for r in [Renderer::Auto, Renderer::Gpu, Renderer::Software] {
            assert_eq!(Renderer::from_index(r.index()), r);
        }
        assert!(intervals(true).telemetry > intervals(false).telemetry);
    }
}
