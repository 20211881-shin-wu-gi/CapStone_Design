using System;

namespace MSIRiskAnalyzer;

// 증거 파일의 기준 및 현재 스냅샷 생성
public static class EvidenceSnapshotAnalyzer
{
    public static EvidenceSnapshot CaptureBaseline(
        string? path,
        EvidenceFileKind fileKind,
        long maxFileSize =
            EvidenceFileHashAnalyzer.DefaultMaxFileSize)
    {
        return Capture(
            path,
            fileKind,
            EvidenceSnapshotRole.Baseline,
            maxFileSize);
    }

    public static EvidenceSnapshot CaptureCurrent(
        string? path,
        EvidenceFileKind fileKind,
        long maxFileSize =
            EvidenceFileHashAnalyzer.DefaultMaxFileSize)
    {
        return Capture(
            path,
            fileKind,
            EvidenceSnapshotRole.Current,
            maxFileSize);
    }

    // 기존 기준 스냅샷과 동일한 경로 및 종류로 재수집
    public static EvidenceSnapshot Recapture(
        EvidenceSnapshot baseline,
        long maxFileSize =
            EvidenceFileHashAnalyzer.DefaultMaxFileSize)
    {
        ArgumentNullException.ThrowIfNull(baseline);

        if (baseline.Role != EvidenceSnapshotRole.Baseline)
        {
            throw new ArgumentException(
                "기준 스냅샷만 재수집 대상으로 사용할 수 있습니다.",
                nameof(baseline));
        }

        if (!baseline.HashCollected ||
            !baseline.PathValidated ||
            !baseline.MetadataConsistent)
        {
            throw new ArgumentException(
                "정상 수집된 기준 스냅샷이 필요합니다.",
                nameof(baseline));
        }

        return CaptureCurrent(
            baseline.FilePath,
            baseline.FileKind,
            maxFileSize);
    }

    private static EvidenceSnapshot Capture(
        string? path,
        EvidenceFileKind fileKind,
        EvidenceSnapshotRole role,
        long maxFileSize)
    {
        // 고도화 9-2의 읽기 전용 해시 분석기 재사용
        EvidenceFileHashResult source =
            EvidenceFileHashAnalyzer.Analyze(
                path,
                fileKind,
                maxFileSize);

        return new EvidenceSnapshot(
            role,
            source);
    }
}
