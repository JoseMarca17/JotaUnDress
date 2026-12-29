"""Phase-1 triage orchestrator routing files to the right next steps."""

from __future__ import annotations

from pathlib import Path

from jud.core.analyzers.archive import analyze_archive
from jud.core.analyzers.audio import analyze_audio
from jud.core.analyzers.document import analyze_document
from jud.core.analyzers.image import analyze_image
from jud.core.carver import scan_embedded
from jud.core.detector import analyze_entropy, detect_identity
from jud.core.strings_scan import scan_strings
from jud.models import (
    AnalysisReport,
    FileFamily,
    Finding,
    RecommendedAction,
    Severity,
)
from jud.utils.io import read_file_bytes, resolve_input_file, sha256_file


def _build_base_findings(report: AnalysisReport) -> list[Finding]:
    """Generate core identity and entropy findings common to every file."""
    findings: list[Finding] = []
    ident = report.identity

    if ident.is_mismatch:
        expected = ", ".join(ident.expected_extensions)
        findings.append(
            Finding(
                severity=Severity.CRITICAL,
                category="identity",
                title=f"Extension mismatch: real format is {ident.format_name}",
                detail=(
                    f"Filename ends with '{ident.actual_extension}', but magic bytes "
                    f"({ident.magic_hex}) match {ident.format_name} ({expected})."
                ),
                suggested_action="carve",
            )
        )

    for hint in ident.polyglot_hints:
        findings.append(
            Finding(
                severity=Severity.WARNING,
                category="polyglot",
                title="Possible polyglot container",
                detail=hint,
                suggested_action="carve",
            )
        )

    if ident.family == FileFamily.TEXT and report.entropy.global_entropy >= 7.0:
        findings.append(
            Finding(
                severity=Severity.WARNING,
                category="entropy",
                title="High global entropy for a text file",
                detail=(
                    f"Entropy is {report.entropy.global_entropy:.2f}/8.00. "
                    "May contain encoded, compressed, or encrypted data."
                ),
            )
        )

    if ident.family != FileFamily.IMAGE and report.entropy.high_regions:
        biggest = max(report.entropy.high_regions, key=lambda r: r.length)
        findings.append(
            Finding(
                severity=Severity.INFO,
                category="entropy",
                title=f"Detected {len(report.entropy.high_regions)} high-entropy region(s)",
                detail=(
                    f"Largest region: offset 0x{biggest.offset:X}, "
                    f"{biggest.length} bytes, entropy {biggest.entropy:.2f}."
                ),
            )
        )

    return findings


def _build_recommended_actions(report: AnalysisReport) -> list[RecommendedAction]:
    """Assemble clear, context-aware next steps in Spanish for the detected file family."""
    actions: list[RecommendedAction] = [
        RecommendedAction(
            action_id="strings",
            label="Buscar texto oculto / flags",
            reason="Escanea ASCII, UTF-16, URLs, Base64, hex y caracteres invisibles.",
        ),
        RecommendedAction(
            action_id="carve",
            label="Extraer archivos escondidos (tail / carving)",
            reason="Saca datos pegados al final o embebidos y los guarda en ./jud_out/.",
        ),
    ]

    family = report.identity.family
    if family == FileFamily.IMAGE:
        actions.extend(
            [
                RecommendedAction(
                    action_id="viewer",
                    label="Analizar ahora por filtros visuales (Visual Lab)",
                    reason=f"Abre la ventana StegOnline++ para esta imagen {report.identity.format_name}.",
                ),
                RecommendedAction(
                    action_id="lsb",
                    label="Revisar bits ocultos (LSB / MSB)",
                    reason="Busca mensajes escondidos en los canales de color.",
                ),
            ]
        )
    elif family == FileFamily.AUDIO:
        actions.append(
            RecommendedAction(
                action_id="spectrogram",
                label="Generar espectrograma / revisar audio",
                reason="Detecta texto o dibujos escondidos en frecuencias y tonos DTMF.",
            )
        )
    elif family == FileFamily.DOCUMENT:
        actions.append(
            RecommendedAction(
                action_id="doc_inspect",
                label="Inspeccionar estructura interna del documento",
                reason=f"Revisa streams, objetos ocultos o XML/media en este {report.identity.format_name}.",
            )
        )
    elif family == FileFamily.ARCHIVE:
        actions.append(
            RecommendedAction(
                action_id="archive_inspect",
                label="Revisar cifrado, comentarios y cabeceras del archivo",
                reason=f"Comprueba trucos como pseudo-encryption en {report.identity.format_name}.",
            )
        )
        if report.identity.format_name == "ZIP":
            actions.append(
                RecommendedAction(
                    action_id="repair_zip",
                    label="Reparar pseudo-encryption del ZIP",
                    reason="Genera una copia limpia en ./jud_out/ quitando bits falsos de cifrado.",
                )
            )

    return actions


def run_triage(path: str | Path) -> AnalysisReport:
    """Execute Phase-1 fast triage on any file and return a unified report."""
    target = resolve_input_file(path)
    data = read_file_bytes(target)
    identity = detect_identity(data, target.name)
    entropy = analyze_entropy(data)

    report = AnalysisReport(
        file_path=str(target),
        file_name=target.name,
        size_bytes=len(data),
        sha256=sha256_file(target),
        identity=identity,
        entropy=entropy,
    )

    report.findings = _build_base_findings(report)

    if identity.family == FileFamily.IMAGE:
        report.findings.extend(analyze_image(data, identity.format_name))
    elif identity.family == FileFamily.AUDIO:
        report.findings.extend(analyze_audio(data, identity.format_name))
    elif identity.family == FileFamily.ARCHIVE:
        report.findings.extend(analyze_archive(data, identity.format_name))
    elif identity.family == FileFamily.DOCUMENT:
        report.findings.extend(analyze_document(data, identity.format_name))

    # Fast tail/embedded preview during Phase-1 triage (no files written yet).
    carved = scan_embedded(data, identity.format_name)
    for hit in carved[:5]:
        if hit.is_tail:
            report.findings.append(
                Finding(
                    severity=Severity.CRITICAL,
                    category="tail",
                    title=f"Tail payload detected ({hit.kind})",
                    detail=f"{hit.length} bytes at offset 0x{hit.offset:X} ({hit.note}).",
                    offset=hit.offset,
                    length=hit.length,
                    suggested_action="carve",
                )
            )
        else:
            report.findings.append(
                Finding(
                    severity=Severity.WARNING,
                    category="carve",
                    title=f"Embedded {hit.kind} signature",
                    detail=f"Found at offset 0x{hit.offset:X} ({hit.note}).",
                    offset=hit.offset,
                    suggested_action="carve",
                )
            )

    # Highlight immediate flag hits or zero-width steganography.
    strings_res = scan_strings(data)
    for flag_hit in strings_res.flags[:5]:
        report.findings.append(
            Finding(
                severity=Severity.CRITICAL,
                category="string",
                title="Flag pattern detected",
                detail=f"{flag_hit.value} (offset 0x{flag_hit.offset:X}, {flag_hit.encoding})",
                offset=flag_hit.offset,
            )
        )
    if strings_res.zero_width_count > 0:
        report.findings.append(
            Finding(
                severity=Severity.WARNING,
                category="text-stego",
                title="Zero-width Unicode characters detected",
                detail=f"Found {strings_res.zero_width_count} invisible codepoint(s).",
            )
        )

    report.actions = _build_recommended_actions(report)
    return report

