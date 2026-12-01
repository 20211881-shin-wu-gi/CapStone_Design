using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 증거 파일의 종류
public enum EvidenceFileKind
{
    Unknown,
    MsiPackage,
    MsiLog,
    CanaryEvidence,
    CustomActionFile,
    SysmonExport,
    AnalysisReport
}

// 파일 해시 수집 상태
public enum EvidenceFileHashStatus
{
    NotAnalyzed,
    Collected,
    NotFound,
    AccessRestricted,
    InvalidPath,
    UnsupportedPath,
    SizeLimitExceeded,
    ChangedDuringRead,
    ReadUnavailable,
    Failed
}

// 증거 파일 해시 수집 결과
public sealed class EvidenceFileHashResult
{
    public EvidenceFileKind FileKind { get; internal set; }

    public EvidenceFileHashStatus Status { get; internal set; }
        = EvidenceFileHashStatus.NotAnalyzed;

    public string FilePath { get; internal set; } = "";

    public string Reason { get; internal set; } = "";

    public string Algorithm => "SHA-256";

    public string Sha256 { get; internal set; } = "";

    public long? FileSize { get; internal set; }

    public long BytesRead { get; internal set; }

    public DateTimeOffset? LastWriteTimeUtc { get; internal set; }

    public DateTimeOffset CollectionStartedUtc { get; internal set; }

    public DateTimeOffset? CollectionCompletedUtc { get; internal set; }

    public bool PathValidated { get; internal set; }

    public bool MetadataConsistent { get; internal set; }

    public bool HashCollected =>
        Status == EvidenceFileHashStatus.Collected &&
        Sha256.Length == 64;

    // 해시 수집만으로 기준 파일과의 일치를 보장하지 않음
    public bool EvidenceIntegrityVerified => false;

    // 파일의 출처와 진위 여부는 별도 검증 대상
    public bool EvidenceAuthenticityVerified => false;

    public bool FileIdentityVerified => false;

    public bool FileContentModified => false;

    public bool RiskVerdictChanged => false;

    public List<string> Limitations { get; } = new();
}
