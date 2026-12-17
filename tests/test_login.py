import json
import os
import pathlib
import stat
import threading
import time

import pytest
from fakes import Clock, IdP, ok

from localvault_sdk import (
    DeviceLoginError,
    LoginRequiredError,
    TokenRefreshError,
    device_login,
    get_access_token,
    logout,
)

AT, RT, AT2, RT2 = "AT-secret-1", "RT-secret-1", "AT-secret-2", "RT-secret-2"


@pytest.fixture
def idp():
    p = IdP()
    yield p
    p.close()


@pytest.fixture
def d(tmp_path):
    return str(tmp_path / "localvault")


def who(idp, **over):
    return {"issuer": idp.issuer, "client_id": "localvault-cli", "audience": "app-server", "org": "acme", **over}


def login(idp, d, clock=None, **extra):
    clock = clock or Clock(advance=False)
    kw = {"offline": True, "on_prompt": lambda t: None, "store_dir": d, "sleep": clock.sleep, "now": clock}
    return device_login(**{**who(idp), **kw, **extra})


def store(d):
    with open(os.path.join(d, "tokens.json")) as f:
        return json.load(f)


def soon():
    return time.time() * 1000 + 290_000


def get(idp, d, **extra):
    return get_access_token(**{**who(idp), "store_dir": d, **extra})


def test_discovery_device_request_scope_prompt_store_modes(idp, d):
    idp.replies = [ok()]
    prompts = []
    clock = Clock()
    r = login(idp, d, clock, on_prompt=prompts.append)
    dev, tok = idp.calls
    assert dev["scope"] == "openid organization:acme app-server offline_access"
    assert dev["client_id"] == "localvault-cli"
    assert idp.device["verification_uri_complete"] in "".join(prompts)
    assert r.access_token == AT
    assert tok["device_code"] == "DC-secret"
    assert tok["grant_type"] == "urn:ietf:params:oauth:grant-type:device_code"
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(os.path.join(d, "tokens.json")).st_mode) == 0o600
    assert os.listdir(d) == ["tokens.json"]
    assert list(store(d)) == [json.dumps([idp.issuer, "localvault-cli", "app-server", "acme"], separators=(",", ":"))]


def test_scope_without_offline(idp, d):
    idp.replies = [ok()]
    login(idp, d, offline=False)
    assert idp.calls[0]["scope"] == "openid organization:acme app-server"


def test_prompt_falls_back_to_uri_and_code(idp, d):
    idp.replies = [ok()]
    del idp.device["verification_uri_complete"]
    prompts = []
    login(idp, d, on_prompt=prompts.append, offline=False)
    assert "https://auth.example/device" in "".join(prompts) and "ABCD-EFGH" in "".join(prompts)


def test_default_prompt_goes_to_stderr(idp, d, capsys):
    idp.replies = [ok()]
    login(idp, d, on_prompt=None)
    out = capsys.readouterr()
    assert "ABCD-EFGH" in out.err and AT not in out.out + out.err


def test_polling_pending_slow_down_success(idp, d):
    idp.replies = [(400, {"error": "authorization_pending"}), (400, {"error": "slow_down"}), ok()]
    clock = Clock()
    assert login(idp, d, clock, offline=False).access_token == AT
    assert clock.sleeps == [5, 5, 10]  # slow_down adds 5 s, and it persists


def test_expired_token_and_access_denied_are_typed(idp, d):
    for code in ("expired_token", "access_denied"):
        idp.replies = [(400, {"error": code})]
        with pytest.raises(DeviceLoginError) as e:
            login(idp, d)
        assert e.value.code == code


def test_expires_in_is_a_hard_deadline(idp, d):
    idp.replies = [(400, {"error": "authorization_pending"})] * 200
    with pytest.raises(DeviceLoginError) as e:
        login(idp, d, Clock())
    assert e.value.code == "timeout"


def test_missing_expires_in_defaults_to_600s(idp, d):
    del idp.device["expires_in"]
    idp.replies = [(400, {"error": "authorization_pending"})] * 200
    clock = Clock()
    with pytest.raises(DeviceLoginError) as e:
        login(idp, d, clock)
    assert e.value.code == "timeout" and 600 <= sum(clock.sleeps) <= 610


def test_get_access_token_valid_no_refresh_then_refresh_below_60s(idp, d):
    idp.replies = [ok()]
    login(idp, d, offline=True)
    n = len(idp.calls)
    assert get(idp, d) == AT
    assert len(idp.calls) == n
    idp.replies = [ok(AT2, RT2)]
    assert get(idp, d, now=lambda: time.time() * 1000 + 250_000) == AT2
    last = idp.token_calls()[-1]
    assert last["grant_type"] == "refresh_token" and last["refresh_token"] == RT
    n = len(idp.calls)
    assert get(idp, d) == AT2
    assert len(idp.calls) == n


def test_failed_refresh_invalid_grant_login_required_entry_removed(idp, d):
    idp.replies = [ok()]
    login(idp, d)
    idp.replies = [(400, {"error": "invalid_grant", "error_description": f"bad {RT}"})]
    with pytest.raises(LoginRequiredError) as e:
        get(idp, d, now=lambda: time.time() * 1000 + 290_000)
    for s in (AT, RT, "DC-secret"):
        assert s not in str(e.value)
    assert store(d) == {}
    with pytest.raises(LoginRequiredError):
        get(idp, d)


def test_no_entry_login_required_and_logout_deletes(idp, d):
    with pytest.raises(LoginRequiredError):
        get(idp, d)
    idp.replies = [ok()]
    login(idp, d, offline=False)
    logout(**who(idp), store_dir=d)
    with pytest.raises(LoginRequiredError):
        get(idp, d)


def test_refuses_wide_file_wide_dir_bad_json_without_leaking(idp, d):
    idp.replies = [ok()]
    login(idp, d, offline=False)
    file = os.path.join(d, "tokens.json")
    os.chmod(file, 0o644)
    with pytest.raises(Exception, match="permissions") as e:
        get(idp, d)
    assert AT not in str(e.value)
    os.chmod(file, 0o600)
    os.chmod(d, 0o755)
    with pytest.raises(Exception, match="permissions"):
        get(idp, d)
    os.chmod(d, 0o700)
    with open(file, "w") as f:
        f.write("not json")
    with pytest.raises(RuntimeError, match="valid JSON"):
        get(idp, d)


def test_token_endpoint_failure_messages_do_not_contain_tokens(idp, d):
    idp.replies = [(500, {"error": "server_error", "error_description": f"leak {AT}"})]
    with pytest.raises(DeviceLoginError) as e:
        login(idp, d)
    assert AT not in str(e.value) and "DC-secret" not in str(e.value)


def test_refresh_502_400_401_and_network_error_keep_the_store(idp, d):
    idp.replies = [ok()]
    login(idp, d)
    before = pathlib.Path(d, "tokens.json").read_text()
    for r in [(502, {}), (400, {"error": "invalid_request"}), (401, {"error": "invalid_grant"}), "reset"]:
        idp.replies = [r]
        with pytest.raises(TokenRefreshError):
            get(idp, d, now=soon)
    assert pathlib.Path(d, "tokens.json").read_text() == before


def test_invalid_grant_400_removes_the_entry(idp, d):
    idp.replies = [ok()]
    login(idp, d)
    idp.replies = [(400, {"error": "invalid_grant"})]
    with pytest.raises(LoginRequiredError):
        get(idp, d, now=soon)
    assert store(d) == {}


def test_concurrent_calls_share_one_refresh(idp, d):
    idp.replies = [ok()]
    login(idp, d)
    n = len(idp.calls)
    idp.replies = [ok(AT2, RT2)]  # a second refresh would hit an empty script and fail
    idp.token_delay = 0.3
    out = []
    ts = [threading.Thread(target=lambda: out.append(get(idp, d, now=soon))) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert out == [AT2, AT2]
    assert len(idp.calls) - n == 1
    assert next(iter(store(d).values()))["refresh_token"] == RT2


def test_invalid_grant_after_other_process_rotated_retries_with_new_token(idp, d):
    idp.replies = [ok()]
    login(idp, d)
    key = next(iter(store(d)))

    def rotate():
        with open(os.path.join(d, "tokens.json"), "w") as f:
            json.dump({key: {"access_token": "x", "refresh_token": "RT-other", "expires_at": 0}}, f)

    idp.replies = [(400, {"error": "invalid_grant"}), ok("AT-3", "RT-3")]
    idp.on_token = rotate
    assert get(idp, d, now=soon) == "AT-3"
    assert idp.token_calls()[-1]["refresh_token"] == "RT-other"
    assert next(iter(store(d).values()))["refresh_token"] == "RT-3"


@pytest.mark.parametrize("bad", [{"org": "acme evil"}, {"org": "*"}, {"org": "a|b"}, {"audience": "x y"}, {"audience": ""}])
def test_input_validation_scope_injection(idp, d, bad):
    with pytest.raises(TypeError):
        login(idp, d, **bad)
    with pytest.raises(TypeError):
        get(idp, d, **bad)
    with pytest.raises(TypeError):
        logout(**who(idp, **bad), store_dir=d)


def test_store_key_no_collision_and_trailing_slash(idp, d):
    idp.replies = [ok("AT-ab", RT)]
    login(idp, d, audience="a.b", org="c")
    idp.replies = [ok("AT-other-client", RT)]
    login(idp, d, audience="a.b", org="c", client_id="other")
    assert len(store(d)) == 2
    assert get(idp, d, audience="a.b", org="c", issuer=idp.issuer + "//") == "AT-ab"


def test_rotated_refresh_token_saved_and_client_id_on_refresh(idp, d):
    idp.replies = [ok()]
    login(idp, d)
    idp.replies = [ok(AT2, RT2, 100)]
    get(idp, d, now=soon)
    assert idp.token_calls()[-1]["client_id"] == "localvault-cli"
    idp.replies = [ok("AT-3", "RT-3")]
    get(idp, d, now=lambda: time.time() * 1000 + 360_000)
    assert idp.token_calls()[-1]["refresh_token"] == RT2


def test_poll_sends_client_id_slow_down_persists(idp, d):
    idp.replies = [(400, {"error": "slow_down"}), (400, {"error": "authorization_pending"}), ok()]
    clock = Clock()
    login(idp, d, clock, offline=False)
    assert idp.token_calls()[0]["client_id"] == "localvault-cli"
    assert clock.sleeps == [5, 10, 10]


def test_refresh_threshold_61s_no_refresh_59s_refresh(idp, d):
    idp.replies = [ok()]
    login(idp, d)
    n = len(idp.calls)
    assert get(idp, d, now=lambda: time.time() * 1000 + 239_000) == AT
    assert len(idp.calls) == n
    idp.replies = [ok(AT2, RT2)]
    assert get(idp, d, now=lambda: time.time() * 1000 + 241_000) == AT2


def test_error_code_outside_whitelist_becomes_failed_not_echoed(idp, d):
    idp.replies = [(400, {"error": f"Evil Code <{AT}>"})]
    with pytest.raises(DeviceLoginError) as e:
        login(idp, d)
    assert e.value.code == "failed" and "Evil" not in str(e.value) and AT not in str(e.value)


def test_symlinked_store_directory_is_refused(idp, d, tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    os.symlink(real, d)
    idp.replies = [ok()]
    with pytest.raises(Exception, match="symlink"):
        login(idp, d)


def test_symlinked_token_file_is_refused(idp, d, tmp_path):
    os.mkdir(d, 0o700)
    target = tmp_path / "elsewhere.json"
    target.write_text("{}")
    os.chmod(target, 0o600)
    os.symlink(target, os.path.join(d, "tokens.json"))
    with pytest.raises(Exception, match="symlink"):
        get(idp, d)


def test_poll_network_error_doubles_interval_and_continues(idp, d):
    idp.replies = ["reset", ok()]
    clock = Clock()
    assert login(idp, d, clock, offline=False).access_token == AT
    assert clock.sleeps == [5, 10]


def test_non_json_responses_become_failed_without_body(idp, d):
    idp.device_reply = (200, f"<html>{AT}")
    with pytest.raises(DeviceLoginError) as e:
        login(idp, d)
    assert e.value.code == "failed" and AT not in str(e.value)
    idp.device_reply = None
    idp.replies = [(502, f"<html>{AT}")]
    with pytest.raises(DeviceLoginError) as e2:
        login(idp, d)
    assert AT not in str(e2.value)


def test_store_owned_by_another_user_is_refused(idp, tmp_path, monkeypatch):
    d = tmp_path / "uid"
    d.mkdir(mode=0o700)
    (d / "tokens.json").write_text("{}")
    os.chmod(d / "tokens.json", 0o600)
    monkeypatch.setattr(os, "getuid", lambda: 4242424)
    with pytest.raises(Exception, match="not owned by the current user"):
        get(idp, str(d))


def test_store_is_byte_compatible_with_the_js_sdk(idp, d):
    idp.replies = [ok(exp=300)]
    clock = Clock(1_700_000_000_000.0, advance=False)
    login(idp, d, clock)
    key = json.dumps([idp.issuer, "localvault-cli", "app-server", "acme"], separators=(",", ":"))
    expected = json.dumps({key: {"access_token": AT, "refresh_token": RT, "expires_at": 1_700_000_300_000}}, separators=(",", ":"))
    assert pathlib.Path(d, "tokens.json").read_text() == expected
    # and a store written by JS (JSON.stringify layout) is readable
    assert get(idp, d, now=lambda: 1_700_000_000_000.0) == AT


def test_tokens_not_in_exception_reprs(idp, d):
    idp.replies = [(400, {"error": "expired_token", "error_description": AT})]
    with pytest.raises(DeviceLoginError) as e:
        login(idp, d)
    assert AT not in repr(e.value)


@pytest.mark.parametrize("field,val", [("expires_in", "soon"), ("interval", "fast"), ("expires_in", [1]), ("interval", True)])
def test_non_numeric_device_timing_is_failed(idp, d, field, val):
    idp.device[field] = val
    with pytest.raises(DeviceLoginError) as e:
        login(idp, d)
    assert e.value.code == "failed"


@pytest.mark.parametrize("field", ["expires_in", "interval"])
@pytest.mark.parametrize("val", [0, -1, float("nan"), float("inf"), float("-inf"), 86401, 10**400])
def test_non_positive_or_non_finite_device_timing_is_failed(idp, d, field, val):
    idp.device[field] = val
    idp.replies = [ok()]
    with pytest.raises(DeviceLoginError) as e:
        login(idp, d)
    assert e.value.code == "failed"
    assert idp.token_calls() == []


def test_empty_refresh_token_in_response_is_kept_like_js_nullish(idp, d):
    idp.replies = [ok()]
    login(idp, d)
    idp.replies = [(200, {"access_token": AT2, "refresh_token": "", "expires_in": 300})]
    get(idp, d, now=soon)
    assert next(iter(store(d).values()))["refresh_token"] == ""
