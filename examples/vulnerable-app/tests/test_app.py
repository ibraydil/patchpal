from app import load_settings, render_greeting


def test_load_settings():
    assert load_settings("debug: true") == {"debug": True}


def test_render_greeting():
    assert render_greeting("Ada") == "Hello Ada!"
