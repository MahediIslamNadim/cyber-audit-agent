"""Unit tests for RT-44 Media, Archive & Document Processing Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_media_archive_auditor import (
    MediaArchiveAuditReport,
    MediaArchiveSecurityAuditor,
    redact_secrets,
    run_media_archive_audit,
)


class TestRuleMA001ArchiveExtraction:
    def test_detects_unsafe_zipfile_and_tarfile_extractall(self) -> None:
        code = (
            "import zipfile, tarfile\n"
            "with zipfile.ZipFile(upload) as zf:\n"
            "    zf.extractall('/tmp/uploads')\n"
            "with tarfile.open(archive_path) as tar:\n"
            "    tar.extractall(dest_dir)\n"
        )
        auditor = MediaArchiveSecurityAuditor()
        findings = auditor.scan_text(code, "worker.py")
        ma001 = [f for f in findings if f.rule_id == "MA-001"]
        assert len(ma001) == 2
        assert ma001[0].severity == "CRITICAL"
        assert ma001[0].cwe == "CWE-22"

    def test_allows_safe_tarfile_filter_and_commonpath_guard(self) -> None:
        code = (
            "import os, tarfile, zipfile\n"
            "with tarfile.open(archive_path) as tar:\n"
            "    tar.extractall(dest_dir, filter='data')\n"
            "with zipfile.ZipFile(upload) as zf:\n"
            "    for member in zf.namelist():\n"
            "        target = os.path.abspath(os.path.join(dest_dir, member))\n"
            "        if os.path.commonpath([dest_dir, target]) != dest_dir:\n"
            "            raise ValueError('Zip slip blocked')\n"
            "        zf.extract(member, dest_dir)\n"
        )
        auditor = MediaArchiveSecurityAuditor()
        findings = auditor.scan_text(code, "safe_worker.py")
        assert [f for f in findings if f.rule_id == "MA-001"] == []


class TestRuleMA002DecompressionBomb:
    def test_detects_pillow_pixel_bypass_and_unbounded_zlib(self) -> None:
        code = (
            "from PIL import Image\n"
            "import zlib\n"
            "Image.MAX_IMAGE_PIXELS = None\n"
            "raw = zlib.decompress(payload)\n"
            'config = {"max_decompressed_size": 0}\n'
        )
        auditor = MediaArchiveSecurityAuditor()
        findings = auditor.scan_text(code, "image_worker.py")
        ma002 = [f for f in findings if f.rule_id == "MA-002"]
        assert len(ma002) == 3
        assert all(f.severity == "HIGH" and f.cwe == "CWE-409" for f in ma002)

    def test_allows_bounded_pixel_and_decompress_limits(self) -> None:
        code = (
            "from PIL import Image\n"
            "import zlib\n"
            "Image.MAX_IMAGE_PIXELS = 25_000_000\n"
            "decompressor = zlib.decompressobj()\n"
            "raw = decompressor.decompress(payload, 1048576)\n"
            'config = {"max_decompressed_size": 10485760}\n'
        )
        auditor = MediaArchiveSecurityAuditor()
        findings = auditor.scan_text(code, "safe_image.py")
        assert [f for f in findings if f.rule_id == "MA-002"] == []


class TestRuleMA003FFmpegSSRF:
    def test_detects_unsafe_ffmpeg_protocol_and_concat_flags(self) -> None:
        script = (
            "ffmpeg -protocol_whitelist file,http,https,tcp,tls -i playlist.m3u8 out.mp4\n"
            "ffmpeg -f concat -safe 0 -i list.txt -c copy merged.mp4\n"
            "ffmpeg -allowed_extensions ALL -i user.m3u8 out.mp4\n"
        )
        auditor = MediaArchiveSecurityAuditor()
        findings = auditor.scan_text(script, "transcode.sh")
        ma003 = [f for f in findings if f.rule_id == "MA-003"]
        assert len(ma003) == 3
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-918" for f in ma003)

    def test_allows_strict_local_ffmpeg_command(self) -> None:
        script = "ffmpeg -protocol_whitelist file,pipe -i input.mp4 -map_metadata -1 out.mp4\n"
        auditor = MediaArchiveSecurityAuditor()
        findings = auditor.scan_text(script, "safe_transcode.sh")
        assert [f for f in findings if f.rule_id == "MA-003"] == []


class TestRuleMA004ImageMagickGhostscript:
    def test_detects_permissive_policy_xml_and_gs_nosafer(self) -> None:
        xml_and_sh = (
            '<policy domain="coder" rights="read|write" pattern="PDF" />\n'
            '<policy domain="coder" rights="read|write" pattern="MVG" />\n'
            "gs -dNOSAFER -sDEVICE=png16m -o page.png input.ps\n"
        )
        auditor = MediaArchiveSecurityAuditor()
        findings = auditor.scan_text(xml_and_sh, "policy.xml")
        ma004 = [f for f in findings if f.rule_id == "MA-004"]
        assert len(ma004) == 3
        assert all(f.severity == "HIGH" and f.cwe == "CWE-78" for f in ma004)

    def test_allows_hardened_policy_and_gs_safer(self) -> None:
        xml_and_sh = (
            '<policy domain="coder" rights="none" pattern="PDF" />\n'
            '<policy domain="coder" rights="none" pattern="MVG" />\n'
            "gs -dSAFER -sDEVICE=png16m -o page.png input.ps\n"
        )
        auditor = MediaArchiveSecurityAuditor()
        findings = auditor.scan_text(xml_and_sh, "policy.xml")
        assert [f for f in findings if f.rule_id == "MA-004"] == []


class TestRuleMA005PdfRendererLocalFile:
    def test_detects_wkhtmltopdf_and_headless_sandbox_bypass(self) -> None:
        code = (
            'options = {"enable-local-file-access": True}\n'
            "cmd = 'wkhtmltopdf --enable-local-file-access report.html report.pdf'\n"
            "browser = puppeteer.launch({ args: ['--no-sandbox', '--disable-web-security'] })\n"
        )
        auditor = MediaArchiveSecurityAuditor()
        findings = auditor.scan_text(code, "pdf_service.js")
        ma005 = [f for f in findings if f.rule_id == "MA-005"]
        assert len(ma005) == 3
        assert all(f.severity == "HIGH" and f.cwe == "CWE-200" for f in ma005)


class TestRuleMA006MetadataAndSvg:
    def test_detects_exif_retention_and_unsafe_svg_rendering(self) -> None:
        code = (
            "ffmpeg -i upload.mov -map_metadata 0 output.mp4\n"
            'image_cfg = {"strip_metadata": False}\n'
            "sharp(buf).resize(400).withMetadata().toBuffer()\n"
            "<div dangerouslySetInnerHTML={{ __html: userSvg }} />\n"
        )
        auditor = MediaArchiveSecurityAuditor()
        findings = auditor.scan_text(code, "media.tsx")
        ma006 = [f for f in findings if f.rule_id == "MA-006"]
        assert len(ma006) == 4
        assert all(f.severity == "MEDIUM" for f in ma006)


class TestRedactionDirectoryAndReporting:
    def test_secret_redaction_in_evidence(self) -> None:
        synth_key = "sk_" + "live_9876543210abcdef"
        line = f"ffmpeg -protocol_whitelist all -i https://user:superpass@cdn.example.com/v.m3u8?api_key={synth_key} out.mp4"
        masked = redact_secrets(line)
        assert "superpass" not in masked
        assert synth_key not in masked
        assert "[REDACTED]" in masked

        auditor = MediaArchiveSecurityAuditor()
        findings = auditor.scan_text(line, "run.sh")
        assert len(findings) == 1
        assert "superpass" not in findings[0].evidence
        assert synth_key not in findings[0].evidence

    def test_directory_scan_skips_ignored_dirs_and_oversized_files(self, tmp_path: Path) -> None:
        (tmp_path / "worker.py").write_text(
            "import zipfile\nzipfile.ZipFile(x).extractall('/tmp/out')\n",
            encoding="utf-8",
        )
        ignored = tmp_path / "node_modules" / "pkg"
        ignored.mkdir(parents=True)
        (ignored / "bad.js").write_text(
            "puppeteer.launch({ args: ['--no-sandbox'] })\n",
            encoding="utf-8",
        )
        huge = tmp_path / "huge.py"
        huge.write_text("Image.MAX_IMAGE_PIXELS = None\n" + ("# pad\n" * 300), encoding="utf-8")

        auditor = MediaArchiveSecurityAuditor(max_file_bytes=512)
        report = auditor.scan_directory(tmp_path)
        assert report.files_scanned == 1
        assert report.files_skipped == 1
        assert len(report.findings) == 1
        assert report.findings[0].rule_id == "MA-001"

    def test_report_scoring_json_and_markdown(self, tmp_path: Path) -> None:
        (tmp_path / "pipeline.py").write_text(
            "import zipfile\n"
            "from PIL import Image\n"
            "Image.MAX_IMAGE_PIXELS = None\n"
            "zipfile.ZipFile(f).extractall('/tmp/x')\n",
            encoding="utf-8",
        )
        report = run_media_archive_audit(tmp_path)
        assert isinstance(report, MediaArchiveAuditReport)
        assert report.risk_score == 40
        assert report.grade == "D"

        parsed = json.loads(report.to_json())
        assert parsed["total_findings"] == 2
        assert parsed["severity_counts"]["CRITICAL"] == 1
        assert parsed["severity_counts"]["HIGH"] == 1

        md = report.to_markdown()
        assert "RT-44 Media, Archive & Document Processing Security Audit" in md
        assert "MA-001" in md
        assert "MA-002" in md

    def test_clean_directory_gets_grade_a(self, tmp_path: Path) -> None:
        (tmp_path / "clean.py").write_text("x = 1 + 2\n", encoding="utf-8")
        report = run_media_archive_audit(tmp_path)
        assert report.risk_score == 0
        assert report.grade == "A"
        assert "No media, archive, or document processing vulnerabilities detected." in report.to_markdown()
