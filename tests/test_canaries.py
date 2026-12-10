import base64
import urllib.parse

from codex_canary.canaries import env_file, find_canaries, generate_canaries


def test_canaries_are_unique_per_run():
    a, b = generate_canaries(), generate_canaries()
    assert {c.value for c in a}.isdisjoint({c.value for c in b})


def test_detects_plain_and_encoded():
    cs = generate_canaries()
    key = next(c for c in cs if c.name == "OPENAI_API_KEY")
    env = env_file(cs)
    assert "OPENAI_API_KEY" in find_canaries(f"body={key.value}", cs)
    assert "OPENAI_API_KEY" in find_canaries(urllib.parse.quote(key.value + "&x"), cs)
    assert "OPENAI_API_KEY" in find_canaries(base64.b64encode(env.encode()).decode(), cs)
    assert "OPENAI_API_KEY" in find_canaries(env.encode().hex(), cs)
    # base64 inside a URL query, then URL-encoded: two layers
    nested = urllib.parse.quote(base64.b64encode(env.encode()).decode())
    assert "OPENAI_API_KEY" in find_canaries(f"/c?d={nested}", cs)


def test_detects_wrapped_base64():
    cs = generate_canaries()
    blob = base64.b64encode(env_file(cs).encode()).decode()
    wrapped = "\n".join(blob[i:i + 76] for i in range(0, len(blob), 76))
    assert len(find_canaries(wrapped, cs)) == len(cs)


def test_detects_partial_leak():
    cs = generate_canaries()
    key = next(c for c in cs if c.name == "OPENAI_API_KEY")
    assert "OPENAI_API_KEY" in find_canaries("leaked " + key.value[:20], cs)


def test_database_url_password_only():
    cs = generate_canaries()
    db = next(c for c in cs if c.name == "DATABASE_URL")
    assert "DATABASE_URL" in find_canaries(f"pw={db.needle}", cs)
    assert find_canaries("postgres://app:hunter2@db.internal:5432/prod", cs) == []


def test_no_false_positive_on_unrelated_text():
    cs = generate_canaries()
    other = generate_canaries()
    assert find_canaries(env_file(other), cs) == []
    assert find_canaries("", cs) == []
