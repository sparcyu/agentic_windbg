from awdbg.core import shape_text


def test_short_text_untouched(tmp_path):
    text, meta = shape_text("hello\nworld\n", 100, tmp_path / "out.txt")
    assert text == "hello\nworld\n"
    assert meta == {}
    assert not (tmp_path / "out.txt").exists()


def test_long_text_truncated_and_saved(tmp_path):
    full = "".join(f"line {i:05d}\n" for i in range(5000))
    text, meta = shape_text(full, 1000, tmp_path / "out.txt")
    assert meta["truncated"] is True
    assert (tmp_path / "out.txt").read_text() == full
    assert len(text) < 1300
    assert text.startswith("line 00000\n")
    assert text.rstrip().endswith("line 04999")
    assert "omitted" in text and str(tmp_path / "out.txt") in text


def test_grep_filters_lines(tmp_path):
    full = "alpha 1\nbeta 2\nALPHA 3\n"
    text, meta = shape_text(full, 1000, tmp_path / "out.txt", grep="alpha")
    assert text == "alpha 1\nALPHA 3"
    assert meta["grep"] == {"pattern": "alpha", "matched_lines": 2, "total_lines": 3}


def test_zero_max_chars_disables_truncation(tmp_path):
    full = "x" * 50000
    text, meta = shape_text(full, 0, tmp_path / "out.txt")
    assert text == full and meta == {}
