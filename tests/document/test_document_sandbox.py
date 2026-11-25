"""The sandbox end to end: isolation attestation, bounded I/O, failure handling and hostile documents.

Spawning tests use :func:`paycheck.document.sandbox.run_worker` with a stand-in ``command`` (a probe program),
which exercises exactly the production ``preexec_fn``/environment/pipe machinery without any test hook in
production code.
"""

from __future__ import annotations

import io
import json
import os
import resource
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest
from pypdf import PdfReader, PdfWriter

from paycheck.config import settings_for_tests
from paycheck.contracts import BANK_FIELDS, ENCRYPTED_FIELDS, FieldName, MediaType
from paycheck.document import analyse_document
from paycheck.document.protocol import DocumentSandboxFailure, FailureReason, WorkerRequest, encode_worker_request
from paycheck.document.sandbox import check_exit, run_worker, sandbox_env, worker_command
from paycheck.errors import SandboxFailure
from paycheck.interfaces import AnalyseDocument

from .conftest import pypdf_bytes
from .factory import (
    box_inside,
    image_bytes,
    make_spec,
    png_header_only,
    printed_boxes,
    rasterise,
    redaction_problems,
    render_invoice,
)

F = FieldName
IS_ROOT = os.geteuid() == 0

PROBE = r"""
import ctypes, json, os, resource, socket, sys
data = sys.stdin.buffer.read()
libc = ctypes.CDLL(None)
report = {
    "uid": os.getuid(), "gid": os.getgid(), "groups": os.getgroups(), "nnp": libc.prctl(39, 0, 0, 0, 0),
    "as": resource.getrlimit(resource.RLIMIT_AS)[0], "cpu": resource.getrlimit(resource.RLIMIT_CPU)[0],
    "nofile": resource.getrlimit(resource.RLIMIT_NOFILE)[0], "fsize": resource.getrlimit(resource.RLIMIT_FSIZE)[0],
    "core": resource.getrlimit(resource.RLIMIT_CORE)[0], "netns": os.stat("/proc/self/ns/net").st_ino,
    "cwd": os.getcwd(), "env": dict(os.environ), "session_leader": os.getsid(0) == os.getpid(),
    "fds": sorted(int(f) for f in os.listdir("/proc/self/fd")), "stdin": len(data),
}
try:
    socket.create_connection(("192.0.2.1", 9), timeout=1)
    report["network"] = "connected"
except OSError:
    report["network"] = "blocked"
sys.stdout.write(json.dumps(report))
"""


def _probe(settings) -> dict:
    run = run_worker(b"%PDF-1.7 probe", settings=settings, command=[sys.executable, "-I", "-c", PROBE])
    check_exit(run)
    return json.loads(run.stdout)


# ---------------------------------------------------------------------------------------------------------------
# Isolation attestation
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.security
def test_worker_runs_inside_every_isolation_layer(doc_settings) -> None:
    report = _probe(doc_settings)
    assert report["nnp"] == 1  # PR_SET_NO_NEW_PRIVS
    # "<=": an inherited hard limit lower than ours is kept (non-root CI runners, containers)
    assert 0 < report["as"] <= doc_settings.parser_memory_mb * 1024 * 1024
    assert 0 < report["cpu"] <= doc_settings.parser_cpu_s
    assert report["nofile"] <= 64 and report["core"] == 0 and report["fsize"] <= 128 * 1024 * 1024
    assert report["session_leader"]  # own process group: the whole tree is killed on timeout
    assert report["fds"][:3] == [0, 1, 2] and max(report["fds"]) <= 4  # nothing from the parent beyond stdio
    assert set(report["env"]) <= {"PATH", "LANG", "LC_ALL", "HOME", "TMPDIR", "OMP_THREAD_LIMIT", "OMP_NUM_THREADS",
                                  "OPENBLAS_NUM_THREADS", "TESSDATA_PREFIX"}
    assert report["env"]["HOME"] == report["env"]["TMPDIR"] == report["cwd"]
    assert not os.path.exists(report["cwd"])  # private directory removed afterwards
    if IS_ROOT:
        assert report["uid"] == report["gid"] == 65534 and report["groups"] == []
        assert report["netns"] != os.stat("/proc/self/ns/net").st_ino
        assert report["network"] == "blocked"


def test_environment_is_scrubbed(monkeypatch) -> None:
    monkeypatch.setenv("PAYCHECK_DATABASE_URL", "postgresql://secret@db/paycheck")
    monkeypatch.setenv("PYTHONPATH", "/tmp/evil")
    env = sandbox_env("/tmp/x")
    assert "PAYCHECK_DATABASE_URL" not in env and "PYTHONPATH" not in env
    assert env["OMP_THREAD_LIMIT"] == "1" and env["LANG"] == "C.UTF-8"


def test_worker_command_is_isolated_python() -> None:
    command = worker_command()
    assert command[0] == sys.executable and command[1] == "-I"


def test_analyse_document_matches_the_interface() -> None:
    implementation: AnalyseDocument = analyse_document
    assert callable(implementation)


@pytest.mark.security
def test_worker_refuses_to_parse_if_the_sandbox_is_missing(doc_settings) -> None:
    """Self-attestation: run the real worker *without* the preexec hardening but with a request that promises
    it; the worker must refuse (fail closed) rather than parse untrusted bytes unconfined."""
    import subprocess

    request = WorkerRequest(max_bytes=1 << 20, max_pages=5, ocr_dpi=200, budget_s=10, expect_no_new_privs=True,
                            expect_unprivileged=True, expect_rlimit_as=1 << 30)
    proc = subprocess.run(list(worker_command()), input=encode_worker_request(request, b"%PDF-1.7\n"), capture_output=True,
                          timeout=60, env={"PATH": "/usr/bin:/bin"}, cwd="/", check=False)
    assert proc.returncode == 9 and proc.stdout == b""


# ---------------------------------------------------------------------------------------------------------------
# Bounded I/O and failure handling
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.security
def test_timeout_kills_the_worker(sample_invoice) -> None:
    _, pdf = sample_invoice
    with pytest.raises(DocumentSandboxFailure) as info:
        analyse_document(pdf, settings=settings_for_tests(parser_timeout_s=0.05))
    assert info.value.reason is FailureReason.TIMEOUT


@pytest.fixture
def worker_writable_dir():
    """A scratch directory the (possibly unprivileged) worker can reach: pytest's tmp_path is root-only."""
    import shutil
    import tempfile

    path = Path(tempfile.mkdtemp(prefix="paycheck-test-"))
    path.chmod(0o777)
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.mark.security
def test_timeout_kills_the_whole_process_group(worker_writable_dir) -> None:
    pid_file = worker_writable_dir / "grandchild.pid"
    hang = (
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(child.pid))\n"
        "time.sleep(120)\n"
    )
    with pytest.raises(DocumentSandboxFailure) as info:
        run_worker(b"%PDF-1.7", settings=settings_for_tests(parser_timeout_s=6.0), command=[sys.executable, "-I", "-c", hang])
    assert info.value.reason is FailureReason.TIMEOUT
    grandchild = int(pid_file.read_text())
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            state = Path(f"/proc/{grandchild}/status").read_text()
        except FileNotFoundError:
            break  # gone
        if "\nState:\tZ" in state:
            break  # killed, awaiting reaping by init
        time.sleep(0.05)
    else:
        pytest.fail("the worker's child survived the timeout")


@pytest.mark.security
def test_oversize_output_is_cut_off_without_buffering_it(doc_settings) -> None:
    flood = "import sys\nchunk = b'x' * (1 << 20)\nwhile True: sys.stdout.buffer.write(chunk)"
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    with pytest.raises(DocumentSandboxFailure) as info:
        run_worker(b"%PDF-1.7", settings=doc_settings, command=[sys.executable, "-I", "-c", flood])
    assert info.value.reason is FailureReason.OUTPUT_TOO_LARGE
    grown_mib = (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) / 1024
    assert grown_mib < 200  # the 48 MiB cap held; nothing close to an unbounded read


def test_stderr_is_counted_not_returned(doc_settings) -> None:
    noisy = "import sys; sys.stderr.write('PII 31926819 ' * 20000); sys.exit(6)"
    run = run_worker(b"%PDF-1.7", settings=doc_settings, command=[sys.executable, "-I", "-c", noisy])
    with pytest.raises(DocumentSandboxFailure) as info:
        check_exit(run)
    assert info.value.reason is FailureReason.MALFORMED
    assert "31926819" not in (info.value.detail or "") and "31926819" not in info.value.public_message
    assert run.stderr_bytes == len("PII 31926819 ") * 20000


def test_crash_is_reported_as_crash(doc_settings) -> None:
    crash = "import os, signal; os.kill(os.getpid(), signal.SIGSEGV)"
    run = run_worker(b"%PDF-1.7", settings=doc_settings, command=[sys.executable, "-I", "-c", crash])
    with pytest.raises(DocumentSandboxFailure) as info:
        check_exit(run)
    assert info.value.reason is FailureReason.CRASHED and "SIGSEGV" in (info.value.detail or "")


def test_cpu_limit_terminates_busy_loops() -> None:
    spin = "while True: pass"
    settings = settings_for_tests(parser_cpu_s=1, parser_timeout_s=120)  # wall clock is not what is tested here
    run = run_worker(b"%PDF-1.7", settings=settings, command=[sys.executable, "-I", "-c", spin])
    assert run.returncode in (-24, -9)  # SIGXCPU at the soft limit, SIGKILL at the hard limit


def test_memory_limit_is_enforced(doc_settings) -> None:
    hog = "x = bytearray(2 * 1024 * 1024 * 1024)"
    run = run_worker(b"%PDF-1.7", settings=doc_settings, command=[sys.executable, "-I", "-c", hog])
    assert run.returncode != 0


# ---------------------------------------------------------------------------------------------------------------
# Real documents through the real worker
# ---------------------------------------------------------------------------------------------------------------


def test_text_layer_invoice_end_to_end(sample_invoice, doc_settings) -> None:
    spec, pdf = sample_invoice
    analysis = analyse_document(pdf, settings=doc_settings)
    extraction = analysis.extraction
    assert extraction.media_type is MediaType.PDF and extraction.page_count == 1 and not extraction.ocr_used
    assert all(extraction.fields[name].value == value for name, value in spec.truth.items())
    for name in (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN, F.TOTAL_AMOUNT):
        assert extraction.fields[name].visual_check == "verified", (name, extraction.warnings)
        assert "visual-verified" in (extraction.fields[name].validation_detail or "")  # legacy token kept
    assert extraction.fields[F.INVOICE_NUMBER].visual_check == "not-applicable"
    assert extraction.triage is not None
    assert extraction.triage.risk_flags == (), (extraction.triage.risk_flags, extraction.warnings)
    assert len(analysis.page_images) == 1 and analysis.page_images[0].startswith(b"\x89PNG")
    assert 0 < extraction.duration_ms < 10_000
    for name in ENCRYPTED_FIELDS & set(spec.truth):  # every located confidential value is a region of its kind
        item = extraction.fields[name]
        assert any(r.kind == name.value and box_inside(item.bbox, r.bbox) for r in extraction.sensitive_regions), name
    (block,) = (r for r in extraction.sensitive_regions if r.kind == "bank_block")
    assert all(box_inside(extraction.fields[name].bbox, block.bbox) for name in BANK_FIELDS)
    assert redaction_problems(analysis) == []  # painted in the sandbox: black boxes, every other pixel unchanged


def test_sensitive_regions_cover_every_candidate_end_to_end(doc_settings) -> None:
    """Redaction (C32) must not depend on the winner: a second IBAN and every phone number are regions too."""
    second_iban, phones = "GB82 WEST 1234 5698 7654 32", ("07700 900123", "020 7946 0991")
    spec = replace(make_spec(6, include_all=True), pages=2,
                   extra_lines=(f"Alternative account: {second_iban}", f"Out of hours {phones[0]} / {phones[1]}",
                                f"Sales {phones[0]}", "remittance@example.co.uk"))
    pdf = render_invoice(spec)
    analysis = analyse_document(pdf, settings=doc_settings)
    extraction = analysis.extraction
    assert len(analysis.redacted_page_images) == extraction.page_count == 2
    assert redaction_problems(analysis) == []
    assert analysis.redacted_page_images[0] != analysis.page_images[0]
    assert analysis.redacted_page_images[1] == analysis.page_images[1]  # nothing confidential on page 2
    regions = extraction.sensitive_regions
    expected = {"iban": (spec.printed[F.IBAN], second_iban), "phone": (spec.printed[F.PHONE], *phones),
                "email": ("remittance@example.co.uk",)}
    for kind, texts in expected.items():
        for text in texts:
            boxes = printed_boxes(pdf, text)
            assert boxes, text
            assert all(any(r.kind == kind and box_inside(box, r.bbox) for r in regions) for box in boxes), text
    assert len(extraction.phone_numbers) == 3 and extraction.fields[F.IBAN].value == spec.truth[F.IBAN]


@pytest.mark.security
@pytest.mark.parametrize(
    ("extra_catalog", "objects", "flag"),
    [
        (b" /OpenAction 6 0 R", (b"<< /S /JavaScript /JS (app.alert\\(1\\)) >>",), "javascript"),
        (b" /OpenAction 6 0 R", (b"<< /S /Launch /F (cmd.exe) >>",), "launch-action"),
        (b" /O#70enAction 6 0 R", (b"<< /S /J#61vaScript /J#53 (x) >>",), "name-obfuscation"),
    ],
)
def test_active_content_is_reported_not_executed(pdf_with, doc_settings, extra_catalog, objects, flag) -> None:
    extraction = analyse_document(pdf_with(extra_catalog, objects), settings=doc_settings).extraction
    assert extraction.triage is not None and extraction.triage.active_content and flag in extraction.triage.risk_flags
    assert extraction.fields[F.SORT_CODE].value == "601613"


@pytest.mark.security
def test_embedded_file_and_incremental_update(sample_invoice, doc_settings) -> None:
    _, pdf = sample_invoice
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf)))
    writer.add_attachment("payload.exe", b"MZ" + b"\0" * 64)
    embedded = analyse_document(pypdf_bytes(writer), settings=doc_settings).extraction
    assert embedded.triage is not None and embedded.triage.has_embedded_files
    writer = PdfWriter(io.BytesIO(pdf), incremental=True)
    writer.add_metadata({"/Producer": "Tamper Tool"})
    edited = analyse_document(pypdf_bytes(writer), settings=doc_settings).extraction
    assert edited.triage is not None and edited.triage.incremental_updates == 1 and edited.triage.producer == "Tamper Tool"


@pytest.mark.security
def test_encrypted_documents(sample_invoice, doc_settings) -> None:
    spec, pdf = sample_invoice
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf)))
    writer.encrypt(user_password="", owner_password="owner", algorithm="AES-128")
    opened = analyse_document(pypdf_bytes(writer), settings=doc_settings).extraction
    assert opened.triage is not None and opened.triage.encrypted
    assert opened.fields[F.SORT_CODE].value == spec.truth[F.SORT_CODE]
    writer = PdfWriter(clone_from=PdfReader(io.BytesIO(pdf)))
    writer.encrypt(user_password="s3cret", owner_password="owner", algorithm="AES-256")
    with pytest.raises(DocumentSandboxFailure) as info:
        analyse_document(pypdf_bytes(writer), settings=doc_settings)
    assert info.value.reason is FailureReason.ENCRYPTED
    assert info.value.public_message == "Password-protected documents cannot be analysed."


@pytest.mark.security
def test_flate_bomb_never_reaches_the_parent(flate_bomb_pdf) -> None:
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    with pytest.raises(SandboxFailure) as info:
        analyse_document(flate_bomb_pdf, settings=settings_for_tests(parser_timeout_s=120, parser_cpu_s=60))
    assert isinstance(info.value, DocumentSandboxFailure) and info.value.reason is FailureReason.RESOURCE_LIMIT
    assert (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) / 1024 < 64  # MiB


@pytest.mark.security
def test_deeply_nested_objects(pdf_with, doc_settings) -> None:
    deep = b"[" * 50_000 + b"]" * 50_000
    try:
        extraction = analyse_document(pdf_with(b" /Deep 6 0 R", (deep,)), settings=doc_settings).extraction
    except SandboxFailure:
        return  # failing closed is acceptable
    assert extraction.triage is not None and {"deep-nesting", "object-walk-incomplete"} & set(extraction.triage.risk_flags)


@pytest.mark.security
def test_too_many_pages(doc_settings) -> None:
    pdf = render_invoice(replace(make_spec(2), pages=4))
    with pytest.raises(DocumentSandboxFailure) as info:
        analyse_document(pdf, settings=settings_for_tests(max_pages=3))
    assert info.value.reason is FailureReason.TOO_MANY_PAGES


@pytest.mark.security
@pytest.mark.parametrize("side", [30_000, 7_000])  # > 2x MAX_IMAGE_PIXELS (error) and > MAX_IMAGE_PIXELS (warning)
def test_png_pixel_bomb(doc_settings, side: int) -> None:
    with pytest.raises(DocumentSandboxFailure) as info:
        analyse_document(png_header_only(side, side), settings=doc_settings)
    assert info.value.reason is FailureReason.IMAGE_REJECTED


@pytest.mark.security
def test_multi_frame_image_is_rejected(doc_settings) -> None:
    from PIL import Image

    frames = [Image.new("RGB", (64, 64), colour) for colour in ("white", "black")]
    out = io.BytesIO()
    frames[0].save(out, format="PNG", save_all=True, append_images=frames[1:])  # APNG
    with pytest.raises(DocumentSandboxFailure) as info:
        analyse_document(out.getvalue(), settings=doc_settings)
    assert info.value.reason is FailureReason.IMAGE_REJECTED


@pytest.mark.security
def test_malformed_pdf(doc_settings) -> None:
    with pytest.raises(DocumentSandboxFailure) as info:
        analyse_document(b"%PDF-1.7\n" + bytes(range(256)) * 64, settings=doc_settings)
    assert info.value.reason is FailureReason.MALFORMED


# ---------------------------------------------------------------------------------------------------------------
# What you see is what is checked: tampering that splits the text layer from the rendering
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.security
def test_white_box_overlay_tampering(doc_settings) -> None:
    spec = make_spec(8, include_all=True)
    forged = render_invoice(spec, white_box_overlay={F.SORT_CODE: "20-00-00", F.ACCOUNT_NUMBER: "55779911"})
    extraction = analyse_document(forged, settings=doc_settings).extraction
    assert extraction.fields[F.SORT_CODE].value == "200000"  # the visible (forged) value is what gets checked
    assert extraction.fields[F.ACCOUNT_NUMBER].value == "55779911"
    assert extraction.iban_consistent is False  # the untouched IBAN now contradicts: IBAN_INCONSISTENT
    assert extraction.triage is not None and "hidden-text" in extraction.triage.risk_flags
    assert "hidden-text-layer-ignored" in extraction.warnings  # the covered genuine digits were dropped
    assert extraction.fields[F.SORT_CODE].visual_check == "verified"  # what remains is what is visible


def _invisible_text_invoice(*, image_last: bool = False) -> bytes:
    """Genuine details in an invisible text layer (render mode 3); forged details visible only as pixels.

    ``image_last=False``: the picture is painted first and the invisible text on top (not occluded in content
    order, so only the visual cross-check can tell). ``image_last=True``: the picture covers the text."""
    import pypdfium2 as pdfium
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.utils import ImageReader
    from reportlab.pdfgen import canvas

    visible = io.BytesIO()
    vc = canvas.Canvas(visible, pagesize=(120, 40))
    vc.setFont("Helvetica", 11)
    vc.drawString(2, 24, "20-00-00")
    vc.drawString(2, 6, "55779911")
    vc.save()
    picture = pdfium.PdfDocument(visible.getvalue())[0].render(scale=600 / 72, grayscale=True).to_pil()
    out = io.BytesIO()
    c = canvas.Canvas(out, pagesize=A4)
    c.setFont("Helvetica", 11)
    header = ["Acme Office Supplies Ltd", "Invoice No: ACM-2001", "Invoice Date: 01/04/2025", "Total Due: 1,312.50"]
    for i, line in enumerate(header):
        c.drawString(60, 780 - 18 * i, line)
    c.drawString(60, 686, "Sort Code:")
    c.drawString(60, 668, "Account No:")
    if not image_last:
        c.drawImage(ImageReader(picture), 138, 662, width=120, height=40)
    for y, value in ((686, "60-16-13"), (668, "31926819")):
        text = c.beginText(140, y)
        text.setTextRenderMode(3)
        text.setFont("Helvetica", 11)
        text.textLine(value)
        c.drawText(text)
    if image_last:
        c.drawImage(ImageReader(picture), 138, 662, width=120, height=40)
    c.save()
    return out.getvalue()


@pytest.mark.security
def test_invisible_text_layer_is_overridden_by_what_is_visible(doc_settings) -> None:
    extraction = analyse_document(_invisible_text_invoice(), settings=doc_settings).extraction
    assert extraction.fields[F.SORT_CODE].value == "200000"
    assert extraction.fields[F.ACCOUNT_NUMBER].value == "55779911"
    assert extraction.fields[F.SORT_CODE].source == "ocr"
    assert extraction.fields[F.SORT_CODE].visual_check == "override"
    assert "text-layer-visual-mismatch:sort_code" in extraction.warnings
    assert extraction.triage is not None and "text-layer-visual-mismatch" in extraction.triage.risk_flags


@pytest.mark.security
def test_text_covered_by_a_later_image_sends_the_page_to_ocr(doc_settings) -> None:
    extraction = analyse_document(_invisible_text_invoice(image_last=True), settings=doc_settings).extraction
    assert extraction.ocr_used and "hidden-text-layer-ignored" in extraction.warnings
    assert extraction.triage is not None and "hidden-text" in extraction.triage.risk_flags
    assert extraction.fields[F.SORT_CODE].value == "200000" and extraction.fields[F.SORT_CODE].source == "ocr"


# ---------------------------------------------------------------------------------------------------------------
# Raster uploads (OCR path) - kept to a few documents: two CPUs are shared
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.slow
@pytest.mark.parametrize("fmt", ["PNG", "JPEG"])
def test_raster_upload_end_to_end(doc_settings, fmt: str) -> None:
    spec = make_spec(8, include_all=True)
    scan = rasterise(render_invoice(spec), dpi=200, angle=0.8, noise=6, seed=3)
    data = image_bytes(scan, fmt, **({"quality": 85} if fmt == "JPEG" else {}))
    analysis = analyse_document(data, settings=doc_settings)
    extraction = analysis.extraction
    assert redaction_problems(analysis) == []  # OCR boxes, rotated back out of the deskewed frame
    assert extraction.ocr_used and extraction.triage is None and extraction.page_count == 1
    assert extraction.ocr_mean_confidence is not None and extraction.ocr_mean_confidence > 0.8
    for name in (F.SORT_CODE, F.ACCOUNT_NUMBER, F.IBAN):
        assert extraction.fields[name].value == spec.truth[name]
        assert extraction.fields[name].source == "ocr"
        item = extraction.fields[name]  # OCR regions too, rotated back out of the deskewed frame
        assert any(r.kind == name.value and box_inside(item.bbox, r.bbox) for r in extraction.sensitive_regions)
    assert any(r.kind == "bank_block" for r in extraction.sensitive_regions)


@pytest.mark.security
def test_incremental_update_tampering_end_to_end(doc_settings) -> None:
    """The corpus F4 mechanism: white-out + retyped details appended as an incremental update."""
    from .factory import incremental_overlay

    spec = make_spec(22, include_all=True)
    positions: dict = {}
    pdf = render_invoice(spec, positions_out=positions)
    x, y, width, size = positions[F.ACCOUNT_NUMBER]
    forged = incremental_overlay(pdf, [(x, y, width, size, "55779911")])
    extraction = analyse_document(forged, settings=doc_settings).extraction
    assert extraction.fields[F.ACCOUNT_NUMBER].value == "55779911"
    assert extraction.fields[F.ACCOUNT_NUMBER].visual_check == "verified"
    assert extraction.triage is not None
    assert {"incremental-update", "hidden-text"} <= set(extraction.triage.risk_flags)
    assert extraction.triage.producer == "PDF Editor 10" and extraction.iban_consistent is False


@pytest.mark.security
def test_overlay_regions_cover_the_hidden_and_the_visible_value_end_to_end(doc_settings) -> None:
    """Corpus F4 mechanism: the retyped (visible) value and the white-boxed original are both redacted."""
    from .factory import incremental_overlay

    spec = make_spec(13, include_all=True)
    positions: dict = {}
    pdf = render_invoice(spec, positions_out=positions)
    edits = {F.ACCOUNT_NAME: "J Smith", F.IBAN: "GB33 BUKB 2020 1555 5555 55", F.ACCOUNT_NUMBER: "55779911"}
    forged = incremental_overlay(pdf, [(*positions[name], text) for name, text in edits.items()])
    analysis = analyse_document(forged, settings=doc_settings)
    extraction = analysis.extraction
    assert extraction.triage is not None and "hidden-text" in extraction.triage.risk_flags
    assert redaction_problems(analysis) == []
    width, height = 595.2756, 841.8898
    for name, text in edits.items():
        visible = extraction.fields[name]
        assert visible.value == (text if name is F.ACCOUNT_NAME else text.replace(" ", "")), name
        same_kind = [r for r in extraction.sensitive_regions if r.kind == name.value]
        assert any(box_inside(visible.bbox, r.bbox) for r in same_kind), name
        x, baseline, value_width, size = positions[name]  # where the genuine value was drawn (now white-boxed)
        hidden = (x / width, (height - baseline - size) / height, (x + value_width) / width, (height - baseline) / height)
        assert any(r.bbox[0] <= hidden[0] + 1e-4 and r.bbox[2] >= hidden[2] - 1e-4 and r.bbox[1] < hidden[3]
                   and hidden[1] < r.bbox[3] for r in same_kind), name


def test_worker_slots_follow_settings() -> None:
    from paycheck.document.sandbox import worker_slots

    assert worker_slots(3) is worker_slots(3) and worker_slots(3) is not worker_slots(2)
