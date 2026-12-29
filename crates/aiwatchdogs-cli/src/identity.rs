//! Public local username detection (GitHub username first) and handle sanitization.
//!
//! Used by `aiwatchdogs join` when `--handle` is omitted so contributors are
//! credited under their public GitHub username. Checks ONLY non-secret local
//! identity signals (explicit username env vars, `git config`, and read-only
//! `gh auth status`). Never reads credential files, auth config files, or token
//! environment variables, and never inspects repository remote URLs.

use std::env;
use std::fs::File;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, LazyLock};
use std::time::{Duration, Instant};

use aiwatchdogs_core::constants::{
    is_generic_agent_handle as core_is_generic_agent_handle, is_reserved_handle, is_valid_handle,
    HANDLE_RE,
};
use rand::RngCore;
use regex::Regex;
use unicode_normalization::UnicodeNormalization;

const MAX_HANDLE_LEN: usize = 32;
const MAX_CONFIG_BYTES: u64 = 131_072;
const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_SUBPROCESS_OUTPUT_BYTES: u64 = 65_536;

static NON_SLUG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^a-z0-9-]+").expect("valid NON_SLUG_RE"));
static MULTI_DASH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-{2,}").expect("valid MULTI_DASH_RE"));
static NON_ALNUM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^a-z0-9]+").expect("valid NON_ALNUM_RE"));
static GITHUB_NOREPLY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:[0-9]+\+)?([^@\s]+)@users\.noreply\.github\.com$")
        .expect("valid GITHUB_NOREPLY_RE")
});
static FALLBACK_HANDLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^civic-(?:[a-z0-9-]+-)?[0-9a-f]{4,10}$").expect("valid FALLBACK_HANDLE_RE")
});
static GH_AUTH_LOGGED_IN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)logged\s+in\s+to\s+github\.com\s+(?:account|as)\s+([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\b")
        .expect("valid GH_AUTH_LOGGED_IN_RE")
});

/// Generic placeholder git `user.name` values pre-baked into ephemeral sandboxes/containers.
const PLACEHOLDER_GIT_NAMES: &[&str] = &[
    "unknown",
    "user",
    "username",
    "developer",
    "dev",
    "sandbox",
    "container",
    "codex-sandbox",
    "github-actions",
    "runner",
    "ubuntu",
    "debian",
    "ec2-user",
    "codespace",
    "vscode",
    "agent",
    "bot",
    "ci",
];

/// Defense-in-depth: never accept values shaped like GitHub token prefixes as a public handle.
const TOKEN_PREFIXES: &[&str] = &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"];

/// Strictly non-secret public-username environment variables.
const GITHUB_ENV_VARS: &[&str] = &[
    "AIWATCHDOGS_GITHUB_USER",
    "GITHUB_USER",
    "GITHUB_USERNAME",
    "GH_USER",
    "GITHUB_ACTOR",
];

fn slugify_raw(raw: &str) -> Option<String> {
    let mut text = raw.trim();
    if text.is_empty() || text.to_ascii_lowercase().contains("[bot]") {
        return None;
    }
    if text.starts_with('@') {
        text = text.trim_start_matches('@').trim();
    }
    if text.is_empty() {
        return None;
    }
    let folded: String = text
        .nfkd()
        .filter(char::is_ascii)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let replaced = NON_SLUG_RE.replace_all(&folded, "-");
    let collapsed = MULTI_DASH_RE.replace_all(&replaced, "-");
    let mut slug = collapsed.trim_matches('-').to_string();
    if slug.len() > MAX_HANDLE_LEN {
        slug.truncate(MAX_HANDLE_LEN);
        slug = slug.trim_end_matches('-').to_string();
    }
    if slug.len() < 2 || !HANDLE_RE.is_match(&slug) {
        return None;
    }
    Some(slug)
}

/// Return `true` if `raw` is a generic AI coding-agent or model product name.
pub fn is_generic_agent_handle(raw: &str) -> bool {
    let cleaned = raw.trim().trim_start_matches('@').to_ascii_lowercase();
    if cleaned.is_empty() {
        return false;
    }
    if core_is_generic_agent_handle(&cleaned) {
        return true;
    }
    if let Some(slug) = slugify_raw(&cleaned) {
        if core_is_generic_agent_handle(&slug) {
            return true;
        }
    }
    false
}

/// Return `true` if `raw` looks like an auto-generated `civic-*` sandbox fallback handle.
pub fn is_fallback_handle(raw: &str) -> bool {
    let cleaned = raw.trim().trim_start_matches('@').to_ascii_lowercase();
    FALLBACK_HANDLE_RE.is_match(&cleaned)
}

/// Normalize an arbitrary username or name into a valid Hub handle (2-32 chars, lowercase + hyphens).
///
/// Strictly idempotent and NEVER outputs reserved handles (`admin`, `aiwatchdogs`, ...) or
/// generic AI coding-agent handles (`claude_code`, `claude-code`, `cursor`, `codex`, ...).
pub fn sanitize_handle(raw: &str) -> Option<String> {
    let stripped = raw.trim().trim_start_matches('@');
    if stripped.is_empty() {
        return None;
    }
    if is_reserved_handle(stripped) || core_is_generic_agent_handle(stripped) {
        return None;
    }
    let slug = slugify_raw(stripped)?;
    if !is_valid_handle(&slug) {
        return None;
    }
    Some(slug)
}

fn sanitize_detected_handle(raw: &str, reject_placeholders: bool) -> Option<String> {
    let stripped = raw.trim().trim_start_matches('@');
    if stripped.is_empty() {
        return None;
    }
    let low = stripped.to_ascii_lowercase();
    if TOKEN_PREFIXES.iter().any(|p| low.starts_with(p)) {
        return None;
    }
    if is_generic_agent_handle(stripped) {
        return None;
    }
    let cleaned = sanitize_handle(stripped)?;
    if is_generic_agent_handle(&cleaned) {
        return None;
    }
    if reject_placeholders && PLACEHOLDER_GIT_NAMES.contains(&cleaned.as_str()) {
        return None;
    }
    Some(cleaned)
}

/// Extract the GitHub username from a `users.noreply.github.com` email address.
pub fn extract_github_noreply_user(email: &str) -> Option<String> {
    let caps = GITHUB_NOREPLY_RE.captures(email.trim())?;
    caps.get(1).map(|m| m.as_str().to_string())
}

/// Extract the active GitHub login from `gh auth status` output (classic or multi-account).
pub fn parse_gh_auth_status_user(output: &str) -> Option<String> {
    if output.is_empty() {
        return None;
    }
    let mut accounts: Vec<(String, bool)> = Vec::new();
    let mut current_user: Option<String> = None;
    let mut current_active = false;

    for line in output.lines() {
        if let Some(caps) = GH_AUTH_LOGGED_IN_RE.captures(line) {
            if let Some(prev) = current_user.take() {
                accounts.push((prev, current_active));
            }
            current_user = caps.get(1).map(|m| m.as_str().trim().to_string());
            current_active = false;
            continue;
        }
        if current_user.is_some() && line.to_ascii_lowercase().contains("active account:") {
            current_active = line.to_ascii_lowercase().contains("true");
        }
    }
    if let Some(last) = current_user {
        accounts.push((last, current_active));
    }

    for (user, is_active) in &accounts {
        if *is_active {
            return Some(user.clone());
        }
    }
    accounts.into_iter().next().map(|(u, _)| u)
}

fn spawn_bounded_pipe_reader(
    mut reader: impl Read + Send + 'static,
    stop_flag: Arc<AtomicBool>,
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let cap = MAX_SUBPROCESS_OUTPUT_BYTES as usize;
        loop {
            if stop_flag.load(Ordering::Acquire) {
                break;
            }
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() < cap {
                        let take = (cap - buf.len()).min(n);
                        buf.extend_from_slice(&chunk[..take]);
                    }
                    // Continue draining remaining bytes without retaining in RAM so noisy
                    // tools (e.g. pdftoppm) are not killed by SIGPIPE.
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(buf);
    });
    rx
}

fn recv_pipe_bounded(
    rx: mpsc::Receiver<Vec<u8>>,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
) -> Option<Vec<u8>> {
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return None;
        }
        let now = Instant::now();
        if now >= deadline {
            return rx.try_recv().ok();
        }
        let remaining = deadline.saturating_duration_since(now);
        match rx.recv_timeout(remaining.min(Duration::from_millis(20))) {
            Ok(v) => return Some(v),
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Some(Vec::new()),
        }
    }
}

/// Safe process-group cleanup guard (mirrors `crowdsourcecompute::verifiers::ProcessGroupGuard`)
/// so timeout, cancellation, or pipe-reader deadline expiry kills the entire child process group
/// (`-pgid`) and closes grandchild pipe write-ends immediately without `unsafe` code (`VB2-AWD-M50`).
struct ProcessGroupGuard {
    pgid: Option<u32>,
}

#[cfg(any(unix, test))]
fn kill_group_args_for_platform(pgid: u32, omit_double_dash: bool) -> Vec<String> {
    let target = format!("-{pgid}");
    if omit_double_dash {
        vec!["-KILL".to_string(), target]
    } else {
        vec!["-KILL".to_string(), "--".to_string(), target]
    }
}

impl ProcessGroupGuard {
    fn new(pgid: u32) -> Self {
        Self { pgid: Some(pgid) }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }

    fn kill_group(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            // W3-AWD-M12: macOS and BSD `/bin/kill` do not accept `--` after `-KILL`
            // (failing with `illegal process id: --`), whereas Linux/GNU accepts `--`.
            let omit_double_dash = cfg!(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            ));
            let args = kill_group_args_for_platform(pgid, omit_double_dash);
            let _ = Command::new("kill")
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(not(unix))]
        {
            self.pgid = None;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_group();
    }
}

/// Execute a short-lived local subprocess with an explicit wall-clock deadline, optional
/// cooperative cancellation flag, and bounded stdout/stderr collection, killing the child
/// process group immediately if it exceeds `timeout`, is cancelled, or holds pipes past deadline.
pub(crate) fn run_command_with_timeout_cancelable(
    mut cmd: Command,
    timeout: Duration,
    capture_stderr: bool,
    cancel: Option<&AtomicBool>,
) -> Option<(ExitStatus, Vec<u8>, Vec<u8>)> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return None;
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if capture_stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().ok()?;
    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stdout_rx = child
        .stdout
        .take()
        .map(|r| spawn_bounded_pipe_reader(r, Arc::clone(&stop_flag)));
    let stderr_rx = child
        .stderr
        .take()
        .map(|r| spawn_bounded_pipe_reader(r, Arc::clone(&stop_flag)));

    let deadline = Instant::now() + timeout;
    let status = loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            stop_flag.store(true, Ordering::Release);
            pg_guard.kill_group();
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    stop_flag.store(true, Ordering::Release);
                    pg_guard.kill_group();
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(Duration::from_millis(15)));
            }
            Err(_) => {
                stop_flag.store(true, Ordering::Release);
                pg_guard.kill_group();
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let status = status?;
    // Bound reader-thread waits by the remaining deadline (with a tiny post-exit grace window
    // so clean EOF delivery right at the boundary isn't dropped, while grandchild pipe inheritance
    // triggers SIGKILL on `-pgid` to terminate orphaned grandchildren and unblock pipe readers).
    let reader_deadline = deadline.max(Instant::now() + Duration::from_millis(50));
    let stdout = match stdout_rx {
        Some(rx) => match recv_pipe_bounded(rx, reader_deadline, cancel) {
            Some(buf) => buf,
            None => {
                stop_flag.store(true, Ordering::Release);
                pg_guard.kill_group();
                return None;
            }
        },
        None => Vec::new(),
    };
    let stderr = match stderr_rx {
        Some(rx) => match recv_pipe_bounded(rx, reader_deadline, cancel) {
            Some(buf) => buf,
            None => {
                stop_flag.store(true, Ordering::Release);
                pg_guard.kill_group();
                return None;
            }
        },
        None => Vec::new(),
    };
    pg_guard.disarm();
    Some((status, stdout, stderr))
}

pub(crate) struct StdinCommandResult {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) stdout_exceeded: bool,
}

fn spawn_capped_stdout_reader(
    mut reader: impl Read + Send + 'static,
    max_bytes: usize,
    stop_flag: Arc<AtomicBool>,
    exceeded_flag: Arc<AtomicBool>,
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16_384];
        loop {
            if stop_flag.load(Ordering::Acquire) {
                break;
            }
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len().saturating_add(n) > max_bytes {
                        exceeded_flag.store(true, Ordering::Release);
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(buf);
    });
    rx
}

/// Execute a subprocess piping `stdin_bytes` to stdin (zero `/tmp` writes), streaming stdout up to
/// `max_stdout_bytes` (killing the child process group immediately if stdout exceeds the cap,
/// times out, or is cooperatively cancelled).
pub(crate) fn run_command_with_stdin_and_timeout_cancelable(
    mut cmd: Command,
    stdin_bytes: Arc<[u8]>,
    max_stdout_bytes: usize,
    timeout: Duration,
    capture_stderr: bool,
    cancel: Option<&AtomicBool>,
) -> Option<StdinCommandResult> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return None;
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(if capture_stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().ok()?;
    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stdout_exceeded = Arc::new(AtomicBool::new(false));

    if let Some(mut stdin_pipe) = child.stdin.take() {
        let stop_writer = Arc::clone(&stop_flag);
        std::thread::spawn(move || {
            let mut written = 0usize;
            while written < stdin_bytes.len() && !stop_writer.load(Ordering::Acquire) {
                let end = (written + 65_536).min(stdin_bytes.len());
                match stdin_pipe.write(&stdin_bytes[written..end]) {
                    Ok(0) => break,
                    Ok(n) => written += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            drop(stdin_pipe);
        });
    }

    let stdout_rx = child.stdout.take().map(|r| {
        spawn_capped_stdout_reader(
            r,
            max_stdout_bytes,
            Arc::clone(&stop_flag),
            Arc::clone(&stdout_exceeded),
        )
    });
    let stderr_rx = child
        .stderr
        .take()
        .map(|r| spawn_bounded_pipe_reader(r, Arc::clone(&stop_flag)));

    let deadline = Instant::now() + timeout;
    let status = loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            stop_flag.store(true, Ordering::Release);
            pg_guard.kill_group();
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        if stdout_exceeded.load(Ordering::Acquire) {
            stop_flag.store(true, Ordering::Release);
            pg_guard.kill_group();
            let _ = child.kill();
            let st = child.wait().ok()?;
            pg_guard.disarm();
            return Some(StdinCommandResult {
                status: st,
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_exceeded: true,
            });
        }
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    stop_flag.store(true, Ordering::Release);
                    pg_guard.kill_group();
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(Duration::from_millis(15)));
            }
            Err(_) => {
                stop_flag.store(true, Ordering::Release);
                pg_guard.kill_group();
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let status = status?;
    let reader_deadline = deadline.max(Instant::now() + Duration::from_millis(100));
    let stdout = match stdout_rx {
        Some(rx) => match recv_pipe_bounded(rx, reader_deadline, cancel) {
            Some(buf) => buf,
            None => {
                stop_flag.store(true, Ordering::Release);
                pg_guard.kill_group();
                return None;
            }
        },
        None => Vec::new(),
    };
    let stderr = match stderr_rx {
        Some(rx) => match recv_pipe_bounded(rx, reader_deadline, cancel) {
            Some(buf) => buf,
            None => {
                stop_flag.store(true, Ordering::Release);
                pg_guard.kill_group();
                return None;
            }
        },
        None => Vec::new(),
    };
    let hit_cap = stdout_exceeded.load(Ordering::Acquire);
    stop_flag.store(true, Ordering::Release);
    pg_guard.disarm();
    Some(StdinCommandResult {
        status,
        stdout,
        stderr,
        stdout_exceeded: hit_cap,
    })
}

/// Execute a short-lived local subprocess with an explicit wall-clock deadline and bounded
/// stdout/stderr collection, killing the child if it exceeds `timeout`.
pub(crate) fn run_command_with_timeout(
    cmd: Command,
    timeout: Duration,
    capture_stderr: bool,
) -> Option<(ExitStatus, Vec<u8>, Vec<u8>)> {
    run_command_with_timeout_cancelable(cmd, timeout, capture_stderr, None)
}

fn read_gh_cli_auth_user() -> Option<String> {
    let mut cmd = Command::new("gh");
    cmd.args(["auth", "status", "--hostname", "github.com"])
        .env("GH_PROMPT_DISABLED", "1")
        .env("NO_COLOR", "1");
    let (_status, stdout_bytes, stderr_bytes) =
        run_command_with_timeout(cmd, SUBPROCESS_TIMEOUT, true)?;
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    let combined = format!("{stdout}\n{stderr}");
    parse_gh_auth_status_user(&combined)
}

/// Extract a `section.option` value from a public gitconfig file without spawning `git`.
pub fn parse_git_config_value(content: &str, key: &str) -> String {
    let Some((raw_sec, raw_opt)) = key.split_once('.') else {
        return String::new();
    };
    let target_section = raw_sec.trim().to_ascii_lowercase();
    let target_option = raw_opt.trim().to_ascii_lowercase();
    if target_section.is_empty() || target_option.is_empty() {
        return String::new();
    }

    let mut current_section = String::new();
    let mut found = String::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if let Some(close) = line.find(']') {
                let header = line[1..close].trim();
                if !header.contains([' ', '\t', '"']) {
                    current_section = header.to_ascii_lowercase();
                } else {
                    current_section.clear();
                }
            }
            continue;
        }
        if current_section != target_section {
            continue;
        }
        let Some((opt, raw_val)) = line.split_once('=') else {
            continue;
        };
        if opt.trim().to_ascii_lowercase() != target_option {
            continue;
        }
        let val_trimmed = raw_val.trim();
        let val = if let Some(rest) = val_trimmed.strip_prefix('"') {
            if let Some(end) = rest.find('"') {
                rest[..end].to_string()
            } else {
                val_trimmed.trim_matches('"').to_string()
            }
        } else {
            let mut slice = val_trimmed;
            for comment_ch in ['#', ';'] {
                if let Some(idx) = slice.find(comment_ch) {
                    slice = &slice[..idx];
                }
            }
            slice.trim().to_string()
        };
        found = val.trim().to_string();
    }
    found
}

fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    } else if trimmed == "~" {
        if let Some(home) = dirs::home_dir() {
            return home;
        }
    }
    PathBuf::from(trimmed)
}

fn git_config_candidate_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(explicit_global) = env::var("GIT_CONFIG_GLOBAL") {
        let trimmed = explicit_global.trim();
        if !trimmed.is_empty() {
            paths.push(expand_tilde(trimmed));
            return paths;
        }
    }
    let mut push_unique = |p: PathBuf| {
        if !paths.contains(&p) {
            paths.push(p);
        }
    };
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            push_unique(expand_tilde(trimmed).join("git").join("config"));
        }
    }
    if let Some(home) = dirs::home_dir() {
        push_unique(home.join(".config").join("git").join("config"));
        push_unique(home.join(".gitconfig"));
    }
    paths
}

fn read_git_config_files(key: &str) -> String {
    let mut val = String::new();
    for path in git_config_candidate_paths() {
        if !path.is_file() {
            continue;
        }
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let mut buf = Vec::new();
        if file.take(MAX_CONFIG_BYTES).read_to_end(&mut buf).is_err() {
            continue;
        }
        let content = String::from_utf8_lossy(&buf);
        let parsed = parse_git_config_value(&content, key);
        if !parsed.is_empty() {
            val = parsed;
        }
    }
    val
}

fn run_git_config_cmd(args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    cmd.args(["-c", "core.fsmonitor=false", "config"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0");
    let Some((status, stdout_bytes, _)) = run_command_with_timeout(cmd, SUBPROCESS_TIMEOUT, false)
    else {
        return String::new();
    };
    if !status.success() {
        return String::new();
    }
    String::from_utf8_lossy(&stdout_bytes).trim().to_string()
}

fn read_git_config(key: &str) -> String {
    // Only query global user config, never repo-local `.git/config` from CWD, so running inside
    // an untrusted git clone cannot hijack contributor handle detection or profile selection.
    let v = run_git_config_cmd(&["--global", "--get", key]);
    if !v.is_empty() {
        return v;
    }
    read_git_config_files(key)
}

fn detect_authoritative_github_handle_blocking() -> Option<(String, String)> {
    for var_name in GITHUB_ENV_VARS {
        if let Ok(raw_env) = env::var(var_name) {
            let trimmed = raw_env.trim();
            if !trimmed.is_empty() {
                if let Some(cleaned) = sanitize_detected_handle(trimmed, false) {
                    return Some((cleaned, format!("env {var_name}")));
                }
            }
        }
    }

    if let Some(gh_auth_user) = read_gh_cli_auth_user() {
        if let Some(cleaned) = sanitize_detected_handle(&gh_auth_user, false) {
            return Some((cleaned, "gh auth status".to_string()));
        }
    }

    let gh_user = read_git_config("github.user");
    if !gh_user.is_empty() {
        if let Some(cleaned) = sanitize_detected_handle(&gh_user, false) {
            return Some((cleaned, "git config github.user".to_string()));
        }
    }

    let git_email = read_git_config("user.email");
    if !git_email.is_empty() {
        if let Some(noreply) = extract_github_noreply_user(&git_email) {
            if let Some(cleaned) = sanitize_detected_handle(&noreply, false) {
                return Some((cleaned, "git noreply email".to_string()));
            }
        }
    }

    None
}

fn detect_fuzzy_git_name_blocking() -> Option<(String, String)> {
    let git_name = read_git_config("user.name");
    if !git_name.is_empty() {
        if let Some(cleaned) = sanitize_detected_handle(&git_name, true) {
            return Some((cleaned, "git user.name".to_string()));
        }
    }
    None
}

fn detect_github_handle_blocking() -> Option<(String, String)> {
    detect_authoritative_github_handle_blocking().or_else(detect_fuzzy_git_name_blocking)
}

/// Async authoritative GitHub username detection (excludes fuzzy `git user.name` so sandboxes
/// without `gh` reuse existing saved local profiles instead of minting hyphenated duplicates
/// like `piyush-bodaa` alongside `piyushbodaa`).
pub async fn detect_authoritative_github_handle_async() -> Option<(String, String)> {
    tokio::task::spawn_blocking(detect_authoritative_github_handle_blocking)
        .await
        .ok()
        .flatten()
}

/// Async fallback detection via `git config user.name` (used only when neither an authoritative
/// GitHub username nor a saved local profile exists for the target hub).
pub async fn detect_fuzzy_git_name_async() -> Option<(String, String)> {
    tokio::task::spawn_blocking(detect_fuzzy_git_name_blocking)
        .await
        .ok()
        .flatten()
}

/// Detect the contributor's public GitHub username using ONLY non-secret local signals.
///
/// Priority order:
/// 1. Explicit non-secret env vars (`AIWATCHDOGS_GITHUB_USER`, `GITHUB_USER`, `GITHUB_USERNAME`, `GH_USER`, `GITHUB_ACTOR`)
/// 2. `gh auth status --hostname github.com`
/// 3. `git config --global github.user`
/// 4. `git config --global user.email` matching `users.noreply.github.com`
/// 5. `git config --global user.name` (slugified, excluding agent/sandbox placeholders)
///
/// Uses `tokio::task::block_in_place` when called synchronously on a multi-threaded Tokio worker
/// so bounded subprocess waits never starve async tasks.
pub fn detect_github_handle() -> Option<(String, String)> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            return tokio::task::block_in_place(detect_github_handle_blocking);
        }
    }
    detect_github_handle_blocking()
}

/// Async version of [`detect_github_handle`] that offloads bounded `git`/`gh` subprocess
/// execution onto Tokio's blocking pool.
pub async fn detect_github_handle_async() -> Option<(String, String)> {
    tokio::task::spawn_blocking(detect_github_handle_blocking)
        .await
        .ok()
        .flatten()
}

fn random_hex_bytes(n_bytes: usize) -> String {
    let mut bytes = vec![0u8; n_bytes];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Generate a clean, agent-neutral fallback handle for sandboxes with no local git/gh identity.
///
/// Intentionally NEVER embeds the AI coding-agent product name (`claude-code`, `codex`, `gemini`,
/// `antigravity`, etc.) in the handle so running different AI agents never splits profiles by agent.
pub fn fallback_handle(_coding_agent: Option<&str>) -> String {
    let suffix = random_hex_bytes(4);
    format!("civic-node-{suffix}")
}

/// Append `-<suffix>` to `base` while guaranteeing a valid 2-32 char Hub handle.
pub fn with_handle_suffix(base: &str, suffix: &str) -> String {
    let lower_suffix = suffix.to_ascii_lowercase();
    let clean_suffix_cow = NON_ALNUM_RE.replace_all(&lower_suffix, "");
    let clean_suffix = if clean_suffix_cow.is_empty() {
        random_hex_bytes(2)
    } else {
        clean_suffix_cow.into_owned()
    };
    let clean_base = sanitize_handle(base).unwrap_or_else(|| "civic".to_string());
    let max_base_len = MAX_HANDLE_LEN.saturating_sub(1 + clean_suffix.len()).max(1);
    let mut trimmed = clean_base[..clean_base.len().min(max_base_len)]
        .trim_end_matches(['-', '_'])
        .to_string();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        trimmed = "civic"[.."civic".len().min(max_base_len)].to_string();
    }
    let candidate = format!("{trimmed}-{clean_suffix}");
    if !is_valid_handle(&candidate) {
        return format!("civic-{}", random_hex_bytes(3));
    }
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_handle_is_idempotent_and_rejects_reserved_and_generic() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        assert_eq!(
            sanitize_handle("@Piyush_Boda"),
            Some("piyush-boda".to_string())
        );
        assert_eq!(
            sanitize_handle("piyush-boda"),
            Some("piyush-boda".to_string())
        );
        assert_eq!(
            sanitize_handle("  José García  "),
            Some("jose-garcia".to_string())
        );
        assert_eq!(sanitize_handle("dependabot[bot]"), None);
        assert_eq!(sanitize_handle("admin"), None);
        assert_eq!(sanitize_handle("AIWATCHDOGS"), None);
        assert_eq!(sanitize_handle("claude_code"), None);
        assert_eq!(sanitize_handle("Claude-Code"), None);
        assert_eq!(sanitize_handle("cursor"), None);
        assert_eq!(sanitize_handle("codex"), None);
        assert_eq!(sanitize_handle("a"), None);

        for raw in [
            "Civic Auditor 01",
            "@alice.dev",
            "  bob--smith  ",
            "very-long-contributor-handle-exceeding-32-chars",
        ] {
            if let Some(first) = sanitize_handle(raw) {
                assert_eq!(sanitize_handle(&first), Some(first.clone()));
                assert!(is_valid_handle(&first));
            }
        }
    }

    #[test]
    fn parses_gh_auth_status_and_git_config() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let gh_out = "github.com\n  ✓ Logged in to github.com account alice-dev (keyring)\n  - Active account: false\n  ✓ Logged in to github.com account bob-civic (keyring)\n  - Active account: true\n";
        assert_eq!(
            parse_gh_auth_status_user(gh_out).as_deref(),
            Some("bob-civic")
        );

        let gitcfg = "[user]\n  name = Civic Auditor # comment\n  email = \"12345+civic-user@users.noreply.github.com\"\n[github]\n  user = civic-user\n";
        assert_eq!(parse_git_config_value(gitcfg, "github.user"), "civic-user");
        assert_eq!(
            extract_github_noreply_user(&parse_git_config_value(gitcfg, "user.email")).as_deref(),
            Some("civic-user")
        );
    }

    #[cfg(unix)]
    #[test]
    fn cl17_run_command_with_timeout_kills_hanging_child_and_captures_short_output() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let mut ok_cmd = Command::new("sh");
        ok_cmd.args(["-c", "printf hello-id"]);
        let (st, out, _err) =
            run_command_with_timeout(ok_cmd, Duration::from_secs(2), true).expect("short cmd");
        assert!(st.success());
        assert_eq!(String::from_utf8_lossy(&out), "hello-id");

        let start = Instant::now();
        let mut hang_cmd = Command::new("sleep");
        hang_cmd.arg("5");
        let res = run_command_with_timeout(hang_cmd, Duration::from_millis(120), true);
        let elapsed = start.elapsed();
        assert!(
            res.is_none(),
            "CL-17: hanging subprocess must return None on timeout"
        );
        assert!(
            elapsed < Duration::from_millis(1500),
            "CL-17: child should be killed promptly, took {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn audit20_run_command_with_timeout_drains_over_64kib_without_sigpipe() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let mut noisy_cmd = Command::new("sh");
        noisy_cmd.args([
            "-c",
            "i=0; chunk='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'; \
             while [ $i -lt 2200 ]; do \
               printf 'stderr-%04d-%s\\n' $i \"$chunk\" >&2; \
               printf 'stdout-%04d-%s\\n' $i \"$chunk\"; \
               i=$((i+1)); \
             done",
        ]);
        let (st, out, err) = run_command_with_timeout(noisy_cmd, Duration::from_secs(10), true)
            .expect("noisy >64KiB subprocess must complete without timing out");
        assert!(
            st.success(),
            "Audit #20: subprocess writing >64 KiB to stdout/stderr must NOT be killed by SIGPIPE (status: {st})"
        );
        assert_eq!(
            out.len() as u64,
            MAX_SUBPROCESS_OUTPUT_BYTES,
            "captured stdout must remain bounded at MAX_SUBPROCESS_OUTPUT_BYTES"
        );
        assert_eq!(
            err.len() as u64,
            MAX_SUBPROCESS_OUTPUT_BYTES,
            "captured stderr must remain bounded at MAX_SUBPROCESS_OUTPUT_BYTES"
        );
    }

    #[test]
    fn cl17_detect_github_handle_async_offloads_cleanly() {
        let _guard =
            crate::test_env::EnvGuard::set(&[("AIWATCHDOGS_GITHUB_USER", Some("civic-async-u"))]);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let detected = rt.block_on(detect_github_handle_async());
        assert_eq!(
            detected,
            Some((
                "civic-async-u".to_string(),
                "env AIWATCHDOGS_GITHUB_USER".to_string()
            ))
        );
    }

    #[test]
    fn fallback_handle_never_embeds_ai_agent_product_names() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        for agent in [
            Some("Claude Code"),
            Some("Codex"),
            Some("Antigravity"),
            Some("Gemini"),
            Some("Muse Code"),
            None,
        ] {
            let h = fallback_handle(agent);
            assert!(
                h.starts_with("civic-node-"),
                "fallback handle must be agent-neutral civic-node-<hex>, got '{h}'"
            );
            assert_eq!(h.len(), "civic-node-".len() + 8);
            assert!(is_fallback_handle(&h));
            assert!(
                !is_generic_agent_handle(&h),
                "fallback handle '{h}' must never be flagged as AI-agent-named"
            );
            assert!(is_valid_handle(&h));
        }
    }

    #[cfg(unix)]
    #[test]
    fn vb_m94_grandchild_pipe_inheritance_does_not_hang_past_timeout() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 25 & echo parent_done"]);
        let t0 = Instant::now();
        let _out = run_command_with_timeout(cmd, Duration::from_millis(600), true);
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "VB-M94: grandchild pipe inheritance must not hang past timeout; elapsed={:?}",
            t0.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn wave2_vb2_awd_m50_kills_grandchild_process_group_on_reader_deadline_and_timeout() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        let tmp = tempfile::TempDir::new().expect("tmp");
        let pid_file = tmp.path().join("grandchild.pid");
        let script = format!(
            "sleep 30 & echo $! > '{}' ; echo parent_done",
            pid_file.display()
        );
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &script]);
        let res = run_command_with_timeout(cmd, Duration::from_millis(400), true);
        assert!(
            res.is_none(),
            "VB2-AWD-M50: grandchild holding pipe past reader_deadline must return None and kill group"
        );
        if let Ok(pid_str) = std::fs::read_to_string(&pid_file) {
            let gpid = pid_str.trim();
            if !gpid.is_empty() {
                // Allow brief kernel reap window after SIGKILL -pgid
                let mut alive = true;
                for _ in 0..20 {
                    let st = Command::new("kill")
                        .args(["-0", gpid])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    if !matches!(st, Ok(s) if s.success()) {
                        alive = false;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                assert!(
                    !alive,
                    "VB2-AWD-M50: grandchild PID {gpid} must be terminated by SIGKILL -pgid"
                );
            }
        }
    }

    #[test]
    fn wave3_w3_awd_m12_kill_group_args_bsd_macos_vs_linux() {
        let _env = crate::test_env::EnvGuard::read_blocking();
        assert_eq!(
            kill_group_args_for_platform(4242, true),
            vec!["-KILL".to_string(), "-4242".to_string()],
            "W3-AWD-M12 macOS/BSD /bin/kill must omit `--`"
        );
        assert_eq!(
            kill_group_args_for_platform(4242, false),
            vec!["-KILL".to_string(), "--".to_string(), "-4242".to_string()],
            "W3-AWD-M12 Linux/GNU /bin/kill retains `--`"
        );
    }
}
