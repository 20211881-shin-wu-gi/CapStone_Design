using System;

namespace MSIRiskAnalyzer;

// 기준 스냅샷과 현재 스냅샷의 무결성 비교
public static class EvidenceIntegrityAnalyzer
{
    public static EvidenceIntegrityResult Compare(
        EvidenceSnapshot? baseline,
        EvidenceSnapshot? current)
    {
        var result = new EvidenceIntegrityResult
        {
            Baseline = baseline,
            Current = current,
            ComparisonTimeUtc = DateTimeOffset.UtcNow
        };

        AddLimitations(result);

        // 기준 증거 수집 상태 확인
        if (baseline is null)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.BaselineUnavailable,
                "기준 스냅샷이 없습니다.");
        }

        if (baseline.Role != EvidenceSnapshotRole.Baseline)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.InvalidEvidence,
                "기준 스냅샷의 역할이 올바르지 않습니다.");
        }

        if (!baseline.HashCollected ||
            baseline.CollectionStatus !=
                EvidenceFileHashStatus.Collected)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.BaselineUnavailable,
                "기준 해시가 정상적으로 수집되지 않았습니다.");
        }

        // 현재 증거 수집 상태 확인
        if (current is null)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.CurrentUnavailable,
                "현재 스냅샷이 없습니다.");
        }

        if (current.Role != EvidenceSnapshotRole.Current)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.InvalidEvidence,
                "현재 스냅샷의 역할이 올바르지 않습니다.");
        }

        if (!current.HashCollected ||
            current.CollectionStatus !=
                EvidenceFileHashStatus.Collected)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.CurrentUnavailable,
                "현재 해시가 정상적으로 수집되지 않았습니다.");
        }

        // 동일 스냅샷 재사용 방지
        if (baseline.SnapshotId == Guid.Empty ||
            current.SnapshotId == Guid.Empty ||
            baseline.SnapshotId == current.SnapshotId)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.InvalidEvidence,
                "스냅샷 식별 정보가 올바르지 않습니다.");
        }

        // 스냅샷 내부 데이터 유효성 검사
        if (!IsValidSnapshot(baseline) ||
            !IsValidSnapshot(current))
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.InvalidEvidence,
                "스냅샷의 해시 또는 메타데이터가 유효하지 않습니다.");
        }

        // 동일한 해시 알고리즘 사용 여부 확인
        result.AlgorithmMatched =
            string.Equals(
                baseline.Algorithm,
                current.Algorithm,
                StringComparison.OrdinalIgnoreCase);

        if (!result.AlgorithmMatched)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.InvalidEvidence,
                "서로 다른 해시 알고리즘은 비교하지 않습니다.");
        }

        // 경로 및 증거 종류의 일치 여부 확인
        result.PathMatched =
            string.Equals(
                baseline.FilePath,
                current.FilePath,
                StringComparison.OrdinalIgnoreCase);

        result.FileKindMatched =
            baseline.FileKind == current.FileKind;

        if (!result.PathMatched ||
            !result.FileKindMatched)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.IdentityMismatch,
                "기준 증거와 현재 증거의 경로 또는 종류가 다릅니다.");
        }

        // 기준 수집 완료 이후 현재 수집이 시작되었는지 확인
        result.ChronologyValidated =
            baseline.CollectionCompletedUtc.HasValue &&
            current.CollectionCompletedUtc.HasValue &&
            baseline.SnapshotCreatedUtc <=
                current.CollectionStartedUtc &&
            current.SnapshotCreatedUtc <=
                result.ComparisonTimeUtc;

        if (!result.ChronologyValidated)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.InvalidEvidence,
                "기준 및 현재 증거의 수집 시간 관계가 올바르지 않습니다.");
        }

        // SHA-256 및 메타데이터 비교
        result.HashMatched =
            string.Equals(
                baseline.Sha256,
                current.Sha256,
                StringComparison.OrdinalIgnoreCase);

        result.FileSizeMatched =
            baseline.FileSize == current.FileSize;

        if (baseline.LastWriteTimeUtc.HasValue &&
            current.LastWriteTimeUtc.HasValue)
        {
            result.LastWriteTimeMatched =
                baseline.LastWriteTimeUtc ==
                current.LastWriteTimeUtc;
        }

        result.ComparisonPerformed = true;

        // 동일 해시인데 파일 크기가 다르면 증거 불일치로 처리
        if (result.HashMatched == true &&
            result.FileSizeMatched != true)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.InvalidEvidence,
                "해시와 파일 크기 정보가 서로 모순됩니다.");
        }

        // 해시가 다르면 기준과 현재의 내용 차이 확인
        if (result.HashMatched != true)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.Mismatch,
                "기준 SHA-256과 현재 SHA-256이 일치하지 않습니다.");
        }

        // 수정 시각 차이는 내용 불일치와 별도로 표시
        if (result.LastWriteTimeMatched == false)
        {
            return Finish(
                result,
                EvidenceIntegrityStatus.Match,
                "SHA-256과 파일 크기는 일치하지만 수정 시각이 다릅니다.");
        }

        return Finish(
            result,
            EvidenceIntegrityStatus.Match,
            "기준 SHA-256과 현재 SHA-256이 일치합니다.");
    }

    // 스냅샷 내부 데이터의 일관성 검사
    private static bool IsValidSnapshot(
        EvidenceSnapshot snapshot)
    {
        if (!snapshot.PathValidated ||
            !snapshot.MetadataConsistent ||
            !snapshot.HashCollected ||
            string.IsNullOrWhiteSpace(snapshot.FilePath))
        {
            return false;
        }

        if (!Enum.IsDefined(snapshot.FileKind))
            return false;

        if (!string.Equals(
            snapshot.Algorithm,
            "SHA-256",
            StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!IsValidSha256(snapshot.Sha256))
            return false;

        if (!snapshot.FileSize.HasValue ||
            snapshot.FileSize.Value < 0 ||
            snapshot.BytesRead != snapshot.FileSize.Value)
        {
            return false;
        }

        if (!snapshot.CollectionCompletedUtc.HasValue)
            return false;

        if (snapshot.CollectionStartedUtc == default ||
            snapshot.CollectionStartedUtc >
                snapshot.CollectionCompletedUtc.Value ||
            snapshot.CollectionCompletedUtc.Value >
                snapshot.SnapshotCreatedUtc)
        {
            return false;
        }

        return true;
    }

    // SHA-256의 64자리 16진수 형식 검사
    private static bool IsValidSha256(string? hash)
    {
        if (string.IsNullOrWhiteSpace(hash) ||
            hash.Length != 64)
        {
            return false;
        }

        foreach (char c in hash)
        {
            bool isHex =
                (c >= '0' && c <= '9') ||
                (c >= 'A' && c <= 'F') ||
                (c >= 'a' && c <= 'f');

            if (!isHex)
                return false;
        }

        return true;
    }

    private static EvidenceIntegrityResult Finish(
        EvidenceIntegrityResult result,
        EvidenceIntegrityStatus status,
        string reason)
    {
        result.Status = status;
        result.Reason = reason;

        return result;
    }

    // 해시 비교 결과의 해석 범위 명시
    private static void AddLimitations(
        EvidenceIntegrityResult result)
    {
        result.Limitations.Add(
            "해시 일치는 지정된 기준 스냅샷과 현재 파일 내용의 일치를 의미합니다.");

        result.Limitations.Add(
            "기준 스냅샷 생성 이전의 변경 여부는 확인할 수 없습니다.");

        result.Limitations.Add(
            "기준 스냅샷의 출처 및 진위는 검증하지 않았습니다.");

        result.Limitations.Add(
            "해시 불일치만으로 악의적인 증거 조작을 확정하지 않습니다.");

        result.Limitations.Add(
            "경로 일치는 동일한 물리적 파일 객체임을 보장하지 않습니다.");

        result.Limitations.Add(
            "수집 시간은 시스템 시계에 의존하며 신뢰된 타임스탬프가 아닙니다.");

        result.Limitations.Add(
            "파일의 과거 실행 시점 내용과 현재 내용을 직접 연결하지 않습니다.");

        result.Limitations.Add(
            "기존 위험 판정 및 권한상승 검증 상태를 변경하지 않습니다.");
    }
}
