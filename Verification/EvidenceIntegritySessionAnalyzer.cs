using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 복수 증거 파일의 기준 수집 및 재검사 수행
public static class EvidenceIntegritySessionAnalyzer
{
    public const int DefaultMaxTargets = 32;

    public const int AbsoluteMaxTargets = 128;

    public static EvidenceIntegritySessionResult CaptureBaseline(
        IEnumerable<EvidenceIntegrityTarget?> targets,
        int maxTargets = DefaultMaxTargets,
        long maxFileSize =
            EvidenceFileHashAnalyzer.DefaultMaxFileSize)
    {
        ArgumentNullException.ThrowIfNull(targets);

        if (maxTargets < 1 ||
            maxTargets > AbsoluteMaxTargets)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxTargets));
        }

        if (maxFileSize <= 0 ||
            maxFileSize >
                EvidenceFileHashAnalyzer.DefaultMaxFileSize)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxFileSize));
        }

        var session = new EvidenceIntegritySession
        {
            MaxFileSize = maxFileSize
        };

        var result = CreateResult(session);

        // 동일한 파일 종류와 경로의 중복 수집 방지
        var seen = new HashSet<string>(
            StringComparer.OrdinalIgnoreCase);

        foreach (var target in targets)
        {
            session.RequestedTargetCount++;

            // 전체 입력 수를 제한하여 과도한 반복 수집 방지
            if (session.RequestedTargetCount > maxTargets)
            {
                session.TargetLimitReached = true;
                break;
            }

            if (target is null ||
                string.IsNullOrWhiteSpace(target.FilePath) ||
                !Enum.IsDefined(target.FileKind) ||
                target.FileKind == EvidenceFileKind.Unknown)
            {
                session.InvalidTargetCount++;
                continue;
            }

            string key =
                $"{target.FileKind}|{target.FilePath}";

            if (!seen.Add(key))
            {
                session.DuplicateTargetCount++;
                continue;
            }

            // 외부 파일을 변경하지 않고 기준 해시 수집
            EvidenceSnapshot baseline =
                EvidenceSnapshotAnalyzer.CaptureBaseline(
                    target.FilePath,
                    target.FileKind,
                    maxFileSize);

            session.BaselineItems.Add(baseline);
        }

        session.BaselineCompletedUtc =
            DateTimeOffset.UtcNow;

        if (session.CollectedBaselineCount == 0)
        {
            return Finish(
                result,
                EvidenceIntegritySessionStatus.Unavailable,
                "정상 수집된 기준 증거가 없습니다.");
        }

        if (session.UnavailableBaselineCount > 0 ||
            session.InvalidTargetCount > 0 ||
            session.TargetLimitReached)
        {
            return Finish(
                result,
                EvidenceIntegritySessionStatus.Partial,
                "일부 기준 증거만 정상 수집되었습니다.");
        }

        return Finish(
            result,
            EvidenceIntegritySessionStatus.BaselineCaptured,
            "기준 스냅샷 수집을 완료했습니다.");
    }

    // 기존 기준 스냅샷을 변경하지 않고 현재 파일 재검사
    public static EvidenceIntegritySessionResult Verify(
        EvidenceIntegritySession session)
    {
        ArgumentNullException.ThrowIfNull(session);

        var result = CreateResult(session);

        if (!session.BaselineCaptureCompleted ||
            session.BaselineCount == 0)
        {
            return Finish(
                result,
                EvidenceIntegritySessionStatus.Unavailable,
                "비교할 기준 스냅샷이 없습니다.");
        }

        foreach (EvidenceSnapshot baseline in session.Baselines)
        {
            EvidenceSnapshot? current = null;

            // 실패한 기준 스냅샷을 정상 기준으로 재사용하지 않음
            if (baseline.HashCollected &&
                baseline.PathValidated &&
                baseline.MetadataConsistent)
            {
                current = EvidenceSnapshotAnalyzer.Recapture(
                    baseline,
                    session.MaxFileSize);
            }

            EvidenceIntegrityResult comparison =
                EvidenceIntegrityAnalyzer.Compare(
                    baseline,
                    current);

            result.ComparisonItems.Add(comparison);
        }

        // 내용 차이가 존재하면 다른 증거 부족 상태보다 우선 표시
        if (result.MismatchCount > 0)
        {
            return Finish(
                result,
                EvidenceIntegritySessionStatus.ChangesDetected,
                "하나 이상의 기준 증거와 현재 파일 내용이 다릅니다.");
        }

        if (result.MatchCount == 0)
        {
            return Finish(
                result,
                EvidenceIntegritySessionStatus.Unavailable,
                "내용 일치를 확인할 수 있는 증거가 없습니다.");
        }

        if (result.MatchCount != result.TargetCount ||
            result.InvalidCount > 0 ||
            result.UnavailableCount > 0 ||
            session.InvalidTargetCount > 0 ||
            session.TargetLimitReached)
        {
            return Finish(
                result,
                EvidenceIntegritySessionStatus.Partial,
                "일부 증거만 기준 내용과 일치합니다.");
        }

        return Finish(
            result,
            EvidenceIntegritySessionStatus.AllMatched,
            "수집된 모든 비교 대상의 기준 해시와 현재 해시가 일치합니다.");
    }

    private static EvidenceIntegritySessionResult CreateResult(
        EvidenceIntegritySession session)
    {
        var result = new EvidenceIntegritySessionResult
        {
            Session = session,
            SessionId = session.SessionId,
            AnalysisStartedUtc = DateTimeOffset.UtcNow
        };

        result.Limitations.Add(
            "기준 스냅샷은 현재 프로그램 세션에만 보관됩니다.");

        result.Limitations.Add(
            "기준 스냅샷 자체의 진위와 신뢰성을 검증하지 않습니다.");

        result.Limitations.Add(
            "현재 해시 일치는 과거 실행 시점의 파일 내용과 일치함을 보장하지 않습니다.");

        result.Limitations.Add(
            "접근 제한 또는 수집 실패 증거를 정상 일치로 처리하지 않습니다.");

        result.Limitations.Add(
            "내용 차이만으로 악의적인 증거 조작을 확정하지 않습니다.");

        result.Limitations.Add(
            "경로 일치는 물리적 파일 객체의 동일성을 보장하지 않습니다.");

        result.Limitations.Add(
            "파일별 순차 수집이며 전체 증거의 원자적 스냅샷은 아닙니다.");

        result.Limitations.Add(
            "대상 파일 수와 파일별 크기에 제한이 있습니다.");

        result.Limitations.Add(
            "기존 위험 판정 및 권한상승 검증 상태를 변경하지 않습니다.");

        return result;
    }

    private static EvidenceIntegritySessionResult Finish(
        EvidenceIntegritySessionResult result,
        EvidenceIntegritySessionStatus status,
        string reason)
    {
        result.Status = status;
        result.Reason = reason;

        result.AnalysisCompletedUtc =
            DateTimeOffset.UtcNow;

        return result;
    }
}
