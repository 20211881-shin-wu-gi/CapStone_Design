using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 기준 스냅샷과 현재 스냅샷의 비교 상태
public enum EvidenceIntegrityStatus
{
    NotCompared,
    Match,
    Mismatch,
    BaselineUnavailable,
    CurrentUnavailable,
    IdentityMismatch,
    InvalidEvidence
}

// 증거 파일 무결성 비교 결과
public sealed class EvidenceIntegrityResult
{
    public EvidenceIntegrityStatus Status
        { get; internal set; }
        = EvidenceIntegrityStatus.NotCompared;

    public string Reason
        { get; internal set; } = "";

    public EvidenceSnapshot? Baseline
        { get; internal set; }

    public EvidenceSnapshot? Current
        { get; internal set; }

    public DateTimeOffset ComparisonTimeUtc
        { get; internal set; }

    public bool PathMatched
        { get; internal set; }

    public bool FileKindMatched
        { get; internal set; }

    public bool AlgorithmMatched
        { get; internal set; }

    public bool ChronologyValidated
        { get; internal set; }

    public bool ComparisonPerformed
        { get; internal set; }

    public bool? HashMatched
        { get; internal set; }

    public bool? FileSizeMatched
        { get; internal set; }

    public bool? LastWriteTimeMatched
        { get; internal set; }

    // 지정된 기준 스냅샷과 내용이 일치하는지 표시
    public bool BaselineContentMatched =>
        Status == EvidenceIntegrityStatus.Match &&
        ComparisonPerformed &&
        HashMatched == true &&
        FileSizeMatched == true;

    public bool ContentDifferenceDetected =>
        Status == EvidenceIntegrityStatus.Mismatch &&
        ComparisonPerformed;

    // 기준 증거의 신뢰성이 검증되지 않았으므로
    // 전체 증거 무결성 검증 성공으로 확장하지 않음
    public bool EvidenceIntegrityVerified => false;

    public bool EvidenceAuthenticityVerified => false;

    public bool FileIdentityVerified => false;

    public bool UnauthorizedPrivilegeEscalationVerified => false;

    public bool FileContentModified => false;

    public bool RiskVerdictChanged => false;

    public List<string> Limitations { get; } = new();
}
