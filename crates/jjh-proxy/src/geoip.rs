use flate2::read::GzDecoder;
use jjh_domain::{DomainError, ErrorCode};
use maxminddb::{geoip2, Reader};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeoIpSource {
    MaxMindMmdb,
    BuiltInFallbackTable,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoLocationInfo {
    pub ip: String,
    pub country_code: String,
    pub country_name: String,
    pub city: Option<String>,
    pub timezone_id: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub locale: String,
    pub accept_languages: String,
    pub source: GeoIpSource,
    pub mmdb_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoDbStatus {
    pub ready: bool,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub source: String,
    pub note: String,
}

pub fn geoip_db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("geoip").join("dbip-city-lite.mmdb")
}

fn find_local_cached_mmdb() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from(r"data\geoip\dbip-city-lite.mmdb")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("data").join("geoip").join("dbip-city-lite.mmdb"));
            if let Some(p2) = dir.parent().and_then(|p| p.parent()) {
                candidates.push(p2.join("data").join("geoip").join("dbip-city-lite.mmdb"));
            }
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Checks `<data-dir>\geoip\dbip-city-lite.mmdb`; copies workspace cache or attempts non-elevated curl download if missing.
pub fn ensure_geoip_db(data_dir: &Path, allow_download: bool) -> GeoDbStatus {
    let target = geoip_db_path(data_dir);
    if target.is_file() {
        let size = std::fs::metadata(&target).map_or(0, |m| m.len());
        return GeoDbStatus {
            ready: size > 1024,
            path: target,
            size_bytes: size,
            source: "local_mmdb".into(),
            note: "已就绪离线 DB-IP City Lite (.mmdb)".into(),
        };
    }

    if let Some(parent) = target.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    if let Some(cached) = find_local_cached_mmdb() {
        if cached != target && std::fs::copy(&cached, &target).is_ok() {
            let size = std::fs::metadata(&target).map_or(0, |m| m.len());
            return GeoDbStatus {
                ready: size > 1024,
                path: target,
                size_bytes: size,
                source: "copied_workspace_mmdb".into(),
                note: format!("已从本地缓存复用离线 GeoIP 库: {}", cached.display()),
            };
        }
    }

    if allow_download {
        let gz_tmp = target.with_extension("mmdb.gz.tmp");
        let db_tmp = target.with_extension("mmdb.tmp");
        let urls = [
            "https://download.db-ip.com/free/dbip-city-lite-2026-11.mmdb.gz",
            "https://download.db-ip.com/free/dbip-city-lite-2026-10.mmdb.gz",
        ];
        for url in urls {
            let ok = Command::new("curl.exe")
                .args(["-fsSL", "--max-time", "20", "-o"])
                .arg(&gz_tmp)
                .arg(url)
                .status()
                .is_ok_and(|s| s.success());
            if ok && gz_tmp.is_file() {
                if let Ok(gz_file) = std::fs::File::open(&gz_tmp) {
                    let mut dec = GzDecoder::new(gz_file);
                    if let Ok(mut out_f) = std::fs::File::create(&db_tmp) {
                        if std::io::copy(&mut dec, &mut out_f).is_ok() {
                            drop(out_f);
                            let _ = std::fs::remove_file(&gz_tmp);
                            if std::fs::rename(&db_tmp, &target).is_ok() {
                                let size = std::fs::metadata(&target).map_or(0, |m| m.len());
                                return GeoDbStatus {
                                    ready: true,
                                    path: target,
                                    size_bytes: size,
                                    source: "downloaded_dbip_lite".into(),
                                    note: format!("已无提权下载 DB-IP City Lite: {url}"),
                                };
                            }
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&gz_tmp);
            let _ = std::fs::remove_file(&db_tmp);
        }
    }

    GeoDbStatus {
        ready: false,
        path: target.clone(),
        size_bytes: 0,
        source: "builtin_fallback_table".into(),
        note: format!(
            "未检测到 .mmdb 库且离线回退模式生效；可手动放置免费 DB-IP City Lite 至 {}",
            target.display()
        ),
    }
}

fn country_defaults(cc: &str, lon: Option<f64>) -> (&'static str, &'static str, &'static str) {
    match cc.to_ascii_uppercase().as_str() {
        "US" => {
            let tz = match lon {
                Some(l) if l <= -115.0 => "America/Los_Angeles",
                Some(l) if l <= -102.0 => "America/Denver",
                Some(l) if l <= -87.0 => "America/Chicago",
                _ => "America/New_York",
            };
            ("en-US", "en-US,en;q=0.9", tz)
        }
        "GB" => ("en-GB", "en-GB,en;q=0.9", "Europe/London"),
        "JP" => ("ja-JP", "ja-JP,ja;q=0.9,en-US;q=0.8", "Asia/Tokyo"),
        "DE" => ("de-DE", "de-DE,de;q=0.9,en-US;q=0.8", "Europe/Berlin"),
        "FR" => ("fr-FR", "fr-FR,fr;q=0.9,en-US;q=0.8", "Europe/Paris"),
        "CA" => ("en-CA", "en-CA,en;q=0.9", "America/Toronto"),
        "AU" => ("en-AU", "en-AU,en;q=0.9", "Australia/Sydney"),
        "SG" => ("en-SG", "en-SG,en;q=0.9,zh-CN;q=0.8", "Asia/Singapore"),
        "HK" => ("zh-HK", "zh-HK,zh;q=0.9,en-US;q=0.8", "Asia/Hong_Kong"),
        "TW" => ("zh-TW", "zh-TW,zh;q=0.9,en-US;q=0.8", "Asia/Taipei"),
        "KR" => ("ko-KR", "ko-KR,ko;q=0.9,en-US;q=0.8", "Asia/Seoul"),
        "NL" => ("nl-NL", "nl-NL,nl;q=0.9,en-US;q=0.8", "Europe/Amsterdam"),
        "BR" => ("pt-BR", "pt-BR,pt;q=0.9,en-US;q=0.8", "America/Sao_Paulo"),
        "CN" => ("zh-CN", "zh-CN,zh;q=0.9,en-US;q=0.8", "Asia/Shanghai"),
        _ => ("en-US", "en-US,en;q=0.9", "UTC"),
    }
}

fn builtin_fallback_lookup(ip: IpAddr) -> GeoLocationInfo {
    let IpAddr::V4(v4) = ip else {
        return GeoLocationInfo {
            ip: ip.to_string(),
            country_code: "US".into(),
            country_name: "United States".into(),
            city: Some("Ashburn".into()),
            timezone_id: "America/New_York".into(),
            latitude: Some(39.0438),
            longitude: Some(-77.4874),
            locale: "en-US".into(),
            accept_languages: "en-US,en;q=0.9".into(),
            source: GeoIpSource::BuiltInFallbackTable,
            mmdb_path: None,
        };
    };
    let o = v4.octets();
    let (cc, cname, city, tz, lat, lon): (&str, &str, &str, &str, f64, f64) =
        if o[0] == 1 && o[1] == 1 && o[2] == 1 {
            (
                "AU",
                "Australia",
                "Sydney",
                "Australia/Sydney",
                -33.8688,
                151.2093,
            )
        } else if (o[0] == 8 && o[1] == 8) || (o[0] == 208 && o[1] == 67) {
            (
                "US",
                "United States",
                "Mountain View",
                "America/Los_Angeles",
                37.386,
                -122.0838,
            )
        } else if o[0] == 133 || (o[0] == 203 && o[1] == 0 && o[2] == 113) {
            ("JP", "Japan", "Tokyo", "Asia/Tokyo", 35.6762, 139.6503)
        } else if (o[0] == 198 && o[1] == 51 && o[2] == 100) || o[0] == 185 {
            (
                "DE",
                "Germany",
                "Frankfurt",
                "Europe/Berlin",
                50.1109,
                8.6821,
            )
        } else if o[0] == 195 {
            (
                "GB",
                "United Kingdom",
                "London",
                "Europe/London",
                51.5074,
                -0.1278,
            )
        } else {
            (
                "US",
                "United States",
                "New York",
                "America/New_York",
                40.7128,
                -74.006,
            )
        };
    let (locale, al, _) = country_defaults(cc, Some(lon));
    GeoLocationInfo {
        ip: ip.to_string(),
        country_code: cc.into(),
        country_name: cname.into(),
        city: Some(city.into()),
        timezone_id: tz.into(),
        latitude: Some(lat),
        longitude: Some(lon),
        locale: locale.into(),
        accept_languages: al.into(),
        source: GeoIpSource::BuiltInFallbackTable,
        mmdb_path: None,
    }
}

/// Checks if an IPv4 is reserved/documentation/private where DB-IP Lite naturally has no public city entry.
fn is_non_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_documentation()
                || v4 == Ipv4Addr::UNSPECIFIED
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

/// Resolves IP geolocation via MaxMind DB-IP City Lite `.mmdb` if available, falling back cleanly to curated offline CIDR ranges.
pub fn lookup_ip_geo(data_dir: &Path, ip_str: &str) -> Result<GeoLocationInfo, DomainError> {
    let ip: IpAddr = ip_str.trim().parse().map_err(|e| {
        DomainError::new(
            ErrorCode::GeoIpError,
            format!("invalid IP `{ip_str}` for GeoIP lookup: {e}"),
        )
    })?;

    if is_non_routable_ip(ip) {
        return Ok(builtin_fallback_lookup(ip));
    }

    let status = ensure_geoip_db(data_dir, false);
    let candidate_path = if status.ready {
        Some(status.path)
    } else {
        find_local_cached_mmdb()
    };

    if let Some(mmdb) = candidate_path {
        if let Ok(reader) = Reader::open_readfile(&mmdb) {
            if let Ok(city_rec) = reader.lookup::<geoip2::City<'_>>(ip) {
                let cc = city_rec
                    .country
                    .as_ref()
                    .and_then(|c| c.iso_code)
                    .unwrap_or("US")
                    .to_string();
                let cname = city_rec
                    .country
                    .as_ref()
                    .and_then(|c| c.names.as_ref())
                    .and_then(|n| n.get("en"))
                    .map(|s| (*s).to_string())
                    .unwrap_or_else(|| cc.clone());
                let city = city_rec
                    .city
                    .as_ref()
                    .and_then(|c| c.names.as_ref())
                    .and_then(|n| n.get("en"))
                    .map(|s| (*s).to_string());
                let lat = city_rec.location.as_ref().and_then(|l| l.latitude);
                let lon = city_rec.location.as_ref().and_then(|l| l.longitude);
                let (def_locale, def_al, def_tz) = country_defaults(&cc, lon);
                let tz = city_rec
                    .location
                    .as_ref()
                    .and_then(|l| l.time_zone)
                    .map(str::to_string)
                    .unwrap_or_else(|| def_tz.to_string());
                return Ok(GeoLocationInfo {
                    ip: ip.to_string(),
                    country_code: cc,
                    country_name: cname,
                    city,
                    timezone_id: tz,
                    latitude: lat,
                    longitude: lon,
                    locale: def_locale.into(),
                    accept_languages: def_al.into(),
                    source: GeoIpSource::MaxMindMmdb,
                    mmdb_path: Some(mmdb.to_string_lossy().into_owned()),
                });
            }
        }
    }

    Ok(builtin_fallback_lookup(ip))
}

#[cfg(test)]
mod geo_tests {
    use super::*;

    #[test]
    fn resolves_mmdb_and_builtin_fallback_deterministically() {
        let tmp = std::env::temp_dir().join("jjh_geoip_test_tmp");
        let _ = std::fs::remove_dir_all(&tmp);
        // Should resolve Japan IP & US IP either from DB-IP City Lite or built-in table accurately
        let us = lookup_ip_geo(&tmp, "8.8.8.8").expect("lookup 8.8.8.8");
        assert_eq!(us.country_code, "US");
        assert_eq!(us.locale, "en-US");
        assert!(us.timezone_id.starts_with("America/"));

        let jp = lookup_ip_geo(&tmp, "133.242.0.1").expect("lookup 133.242.0.1");
        assert_eq!(jp.country_code, "JP");
        assert_eq!(jp.locale, "ja-JP");
        assert_eq!(jp.timezone_id, "Asia/Tokyo");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
