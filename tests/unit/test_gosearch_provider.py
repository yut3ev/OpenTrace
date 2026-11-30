"""Comprehensive tests for GoSearchProvider & unified username discovery integration."""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path
from typing import Any

import pytest

from opentrace.api.schemas.investigation import InvestigationRequest
from opentrace.config import reset_settings
from opentrace.core.orchestrator import InvestigationOrchestrator
from opentrace.modules.registry import ModuleRegistry, get_default_registry
from opentrace.modules.usernames.gosearch_provider import (
    GOSEARCH_PINNED_COMMIT,
    GoSearchProvider,
    build_gosearch_args,
    canonicalize_profile_url,
    detect_go_toolchain,
    detect_gosearch_executable,
    parse_gosearch_output,
    sanitized_subprocess_env,
    verify_gosearch_version,
)
from opentrace.storage.memory import MemoryStorage


def test_executable_detection_and_missing_executable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_exe = tmp_path / "gosearch.exe"
    fake_exe.write_text("binary", encoding="utf-8")
    assert detect_gosearch_executable(str(fake_exe)) == str(fake_exe)

    monkeypatch.setattr("shutil.which", lambda name: None)
    assert detect_gosearch_executable(str(tmp_path / "nonexistent")) is None


def test_version_verification_and_missing_go(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd, 0, stdout=f"gosearch {GOSEARCH_PINNED_COMMIT[:7]}", stderr=""
        )

    monkeypatch.setattr("subprocess.run", _fake_run)
    ver = verify_gosearch_version("/usr/local/bin/gosearch", GOSEARCH_PINNED_COMMIT)
    assert ver["verified"] is True

    monkeypatch.setattr("shutil.which", lambda name: None)
    go_info = detect_go_toolchain()
    assert go_info["installed"] is False
    assert go_info["meets_minimum"] is False


def test_safe_argument_construction_and_unsupported_inputs() -> None:
    args = build_gosearch_args(
        "alice_dev", "/tmp/out", timeout_seconds=30.0, no_false_positives=True
    )
    assert args == ["-u", "alice_dev", "-o", "/tmp/out", "-t", "30s", "-nfp"]
    assert "-bd" not in args
    assert "--breach-directory" not in args

    with pytest.raises(ValueError, match="email"):
        build_gosearch_args("alice@example.com", "/tmp/out")
    with pytest.raises(ValueError, match="full names"):
        build_gosearch_args("Alice Smith", "/tmp/out")
    with pytest.raises(ValueError, match="invalid characters"):
        build_gosearch_args("alice;rm", "/tmp/out")


def test_sanitized_env_strips_breach_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LEAKCHECK_API_KEY", "secret-leakcheck")
    monkeypatch.setenv("HIBP_API_KEY", "secret-hibp")
    env = sanitized_subprocess_env()
    assert "LEAKCHECK_API_KEY" not in env
    assert "HIBP_API_KEY" not in env


def test_canonical_url_normalization_and_ssrf_rejection() -> None:
    assert (
        canonicalize_profile_url("http://WWW.GitHub.com/alice/?utm_source=x")
        == "https://github.com/alice"
    )
    assert canonicalize_profile_url("http://127.0.0.1/alice") is None
    assert canonicalize_profile_url("http://169.254.169.254/latest") is None


def test_output_parsing_confirmed_uncertain_filtering_dedup_malformed_and_no_breach() -> None:
    sample = """
[+] Found 2 sites with the query alice
:: 001 :: https://github.com/alice
:: 002 :: http://www.github.com/alice/?utm_source=test
:: 003 :: https://gitlab.com/alice
:: 004 :: not-a-valid-url
[?] 1 unverified sites with the query alice (manual check required)
:: 001 :: https://example.org/alice
[+] BreachDirectory results:
:: 001 :: password=leaked_secret_123
"""
    # With no_false_positives=True: uncertain filtered out, breach ignored, duplicate GitHub collapsed
    res_nfp, counts_nfp = parse_gosearch_output(sample, "", "alice", no_false_positives=True)
    assert len(res_nfp) == 2
    assert {r.platform for r in res_nfp} == {"github.com", "gitlab.com"}
    assert all(r.result_status == "Confirmed" for r in res_nfp)
    assert counts_nfp["filtered_out"] == 1
    assert all("leaked_secret_123" not in str(r) for r in res_nfp)

    # With no_false_positives=False: uncertain preserved as Uncertain
    res_all, counts_all = parse_gosearch_output(sample, "", "alice", no_false_positives=False)
    assert len(res_all) == 3
    assert counts_all["uncertain"] == 1
    uncertain = [r for r in res_all if r.result_status == "Uncertain"][0]
    assert uncertain.public_metadata["manual_verification_required"] is True

    # Empty & malformed outputs
    empty_res, _ = parse_gosearch_output("garbled output without markers", "", "alice")
    assert empty_res == []


@pytest.mark.asyncio
async def test_timeout_cancellation_and_crash_handling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_exe = tmp_path / "gosearch.exe"
    fake_exe.write_text("x", encoding="utf-8")
    monkeypatch.setenv("OPENTRACE_GOSEARCH_EXECUTABLE_PATH", str(fake_exe))
    monkeypatch.setenv("OPENTRACE_GOSEARCH_TIMEOUT_SECONDS", "0.05")
    reset_settings()

    class _SlowProc:
        returncode: int | None = None

        async def communicate(self) -> tuple[bytes, bytes]:
            await asyncio.sleep(1.0)
            return b"", b""

        def kill(self) -> None:
            self.returncode = -9

        def terminate(self) -> None:
            self.returncode = -15

        async def wait(self) -> int:
            return self.returncode or -9

    async def _fake_exec_slow(*args: Any, **kwargs: Any) -> _SlowProc:
        return _SlowProc()

    monkeypatch.setattr("asyncio.create_subprocess_exec", _fake_exec_slow)
    provider = GoSearchProvider()
    findings = await provider.run("alice")
    assert findings == []
    assert provider.get_provider_details()["last_run"]["status"] == "timeout"

    # Cancellation
    task = asyncio.create_task(provider.run("alice"))
    await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    # Crash (non-zero exit)
    class _CrashProc:
        returncode = 2

        async def communicate(self) -> tuple[bytes, bytes]:
            return b"", b"panic: runtime error"

    async def _fake_exec_crash(*args: Any, **kwargs: Any) -> _CrashProc:
        return _CrashProc()

    monkeypatch.setattr("asyncio.create_subprocess_exec", _fake_exec_crash)
    findings_crash = await provider.run("alice")
    assert findings_crash == []
    assert provider.get_provider_details()["last_run"]["status"] == "error"
    assert "panic" in provider.get_provider_details()["last_run"]["error_details"]
    reset_settings()


@pytest.mark.asyncio
async def test_provider_health_unsupported_target_and_concurrent_e2e(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_exe = tmp_path / "gosearch.exe"
    fake_exe.write_text("x", encoding="utf-8")
    monkeypatch.setenv("OPENTRACE_GOSEARCH_EXECUTABLE_PATH", str(fake_exe))
    monkeypatch.setenv("OPENTRACE_GOSEARCH_TIMEOUT_SECONDS", "10")
    reset_settings()

    class _SuccessProc:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            out = b"[+] Found 1 sites with the query alice\n:: 001 :: https://github.com/alice\n"
            return out, b""

    async def _fake_exec_ok(*args: Any, **kwargs: Any) -> _SuccessProc:
        return _SuccessProc()

    monkeypatch.setattr("asyncio.create_subprocess_exec", _fake_exec_ok)
    provider = GoSearchProvider()

    # Unsupported target check
    with pytest.raises(ValueError, match="username"):
        await provider.run("alice@example.com", context={"target_type": "email"})

    # Health check
    health = await provider.health_check()
    assert health["module_id"] == "username.gosearch"
    assert health["status"] == "healthy"
    assert health["websites_configured"] == 306

    # Default registry includes GoSearchProvider
    assert get_default_registry().get("username.gosearch") is not None

    # End-to-end unified investigation + concurrent runs
    reg = ModuleRegistry()
    reg.register(provider)
    orch = InvestigationOrchestrator(storage=MemoryStorage(), registry=reg)
    r1, r2 = await asyncio.gather(
        orch.run_investigation(InvestigationRequest(username="alice")),
        orch.run_investigation(InvestigationRequest(username="alice")),
    )
    assert len(r1.findings) == 1
    assert len(r2.findings) == 1
    assert r1.findings[0].data["profile_url"] == "https://github.com/alice"
    reset_settings()
