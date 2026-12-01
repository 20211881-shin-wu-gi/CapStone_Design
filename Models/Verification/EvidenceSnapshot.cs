using System;

namespace MSIRiskAnalyzer;

// 증거 스냅샷의 수집 목적
public enum EvidenceSnapshotRole
{
    Unknown,
    Baseline,
    Current
}

// 파일 해시 수집 결과를 변경 불가능한 스냅샷으로 보관
public sealed class EvidenceSnapshot
{
    public Guid SnapshotId { get; }

    public EvidenceSnapshotRole Role { get; }

    public EvidenceFileKind FileKind { get; }

    public string FilePath { get; }

    public EvidenceFileHashStatus CollectionStatus { get; }

    public string CollectionReason { get; }

    public string Algorithm { get; }

    public string Sha256 { get; }

    public long? FileSize { get; }

    public long BytesRead { get; }

    public DateTimeOffset? LastWriteTimeUtc { get; }

    public DateTimeOffset CollectionStartedUtc { get; }

    public DateTimeOffset? CollectionCompletedUtc { get; }

    public DateTimeOffset SnapshotCreatedUtc { get; }

    public bool PathValidated { get; }

    public bool MetadataConsistent { get; }

    public bool HashCollected { get; }

    // 기준 스냅샷 자체의 신뢰성과 진위는 별도 검증 대상
    public bool BaselineAuthenticityVerified => false;

    public bool FileIdentityVerified => false;

    public bool FileContentModified => false;

    public bool RiskVerdictChanged => false;

    internal EvidenceSnapshot(
        EvidenceSnapshotRole role,
        EvidenceFileHashResult source)
    {
        ArgumentNullException.ThrowIfNull(source);

        SnapshotId = Guid.NewGuid();

        Role = role;

        FileKind = source.FileKind;
        FilePath = source.FilePath;

        CollectionStatus = source.Status;
        CollectionReason = source.Reason;

        Algorithm = source.Algorithm;
        Sha256 = source.Sha256;

        FileSize = source.FileSize;
        BytesRead = source.BytesRead;

        LastWriteTimeUtc = source.LastWriteTimeUtc;

        CollectionStartedUtc =
            source.CollectionStartedUtc;

        CollectionCompletedUtc =
            source.CollectionCompletedUtc;

        SnapshotCreatedUtc =
            DateTimeOffset.UtcNow;

        PathValidated =
            source.PathValidated;

        MetadataConsistent =
            source.MetadataConsistent;

        HashCollected =
            source.HashCollected;
    }
}
