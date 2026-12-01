namespace MSIRiskAnalyzer;

// 수집된 프로세스 생성 기록의 관계를 읽기 전용으로 분석
public static class DynamicProcessRelationAnalyzer
{
    private static bool IsAvailable(
        DynamicEvidenceInfo evidence)
    {
        return evidence.Status == DynamicEvidenceStatus.Available ||
               evidence.Status == DynamicEvidenceStatus.Partial;
    }

    private static DynamicProcessRelationResult Finish(
        DynamicProcessRelationResult result,
        DynamicProcessRelationStatus status,
        string reason)
    {
        result.Status = status;
        result.Reason = reason;
        return result;
    }

    private static DynamicProcessRelationResult CreateResult(
        DynamicEvidenceInfo? parent,
        DynamicEvidenceInfo? child)
    {
        var result = new DynamicProcessRelationResult
        {
            ParentEvidenceId = parent?.EvidenceId ?? "",
            ChildEvidenceId = child?.EvidenceId ?? ""
        };

        result.Limitations.Add(
            "수집된 프로세스 기록 사이의 관계 일치 지표입니다.");

        result.Limitations.Add(
            "동일 MSI 설치 또는 복구 세션이라는 사실은 별도 검증이 필요합니다.");

        result.Limitations.Add(
            "프로세스 종료 시점과 전체 생존 기간은 검증하지 않습니다.");

        result.Limitations.Add(
            "원본 로그의 무결성과 비인가 권한상승 여부는 확정하지 않습니다.");

        return result;
    }

    // 부모 프로세스와 자식 프로세스의 직접 관계 비교
    public static DynamicProcessRelationResult Analyze(
        DynamicEvidenceInfo? parent,
        DynamicEvidenceInfo? child)
    {
        var result = CreateResult(parent, child);

        if (parent is null || child is null)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.MissingEvidence,
                "부모 또는 자식 프로세스 증거가 없습니다.");
        }

        if (parent.Source != DynamicEvidenceSource.Sysmon ||
            child.Source != DynamicEvidenceSource.Sysmon ||
            string.IsNullOrWhiteSpace(parent.EvidenceId) ||
            string.IsNullOrWhiteSpace(child.EvidenceId) ||
            string.Equals(
                parent.EvidenceId,
                child.EvidenceId,
                StringComparison.Ordinal))
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.Invalid,
                "프로세스 관계 분석 입력이 유효하지 않습니다.");
        }

        if (parent.Status == DynamicEvidenceStatus.AccessRestricted ||
            child.Status == DynamicEvidenceStatus.AccessRestricted)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.AccessRestricted,
                "프로세스 증거 조회가 제한되었습니다.");
        }

        if (parent.Status == DynamicEvidenceStatus.Invalid ||
            child.Status == DynamicEvidenceStatus.Invalid ||
            !Enum.IsDefined(parent.Status) ||
            !Enum.IsDefined(child.Status))
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.Invalid,
                "유효하지 않은 프로세스 증거입니다.");
        }

        // 프로세스 생성 기록만 관계 분석에 사용
        if (!IsAvailable(parent) ||
            !IsAvailable(child) ||
            !parent.RuntimeExecutionObserved ||
            !child.RuntimeExecutionObserved ||
            !parent.IsHistoricalEvidence ||
            !child.IsHistoricalEvidence)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.MissingEvidence,
                "비교 가능한 프로세스 생성 증거가 부족합니다.");
        }

        // 서로 다른 컴퓨터의 GUID를 연결하지 않음
        if (string.IsNullOrWhiteSpace(parent.ComputerName) ||
            string.IsNullOrWhiteSpace(child.ComputerName))
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.MissingEvidence,
                "컴퓨터 식별 정보가 부족합니다.");
        }

        result.ComputerMatched = string.Equals(
            parent.ComputerName.Trim(),
            child.ComputerName.Trim(),
            StringComparison.OrdinalIgnoreCase);

        if (!result.ComputerMatched)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.DifferentComputer,
                "서로 다른 컴퓨터에서 수집된 증거입니다.");
        }

        if (!parent.ProcessGuid.HasValue ||
            !child.ProcessGuid.HasValue ||
            !child.ParentProcessGuid.HasValue)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.MissingEvidence,
                "프로세스 관계 확인에 필요한 GUID가 부족합니다.");
        }

        if (parent.ProcessGuid.Value == Guid.Empty ||
            child.ProcessGuid.Value == Guid.Empty ||
            child.ParentProcessGuid.Value == Guid.Empty ||
            parent.ProcessGuid.Value == child.ProcessGuid.Value ||
            child.ProcessGuid.Value == child.ParentProcessGuid.Value)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.Invalid,
                "빈 GUID 또는 자기 참조 관계가 확인되었습니다.");
        }

        // 부모 GUID와 자식의 ParentProcessGuid 비교
        result.ProcessGuidMatched =
            parent.ProcessGuid.Value ==
            child.ParentProcessGuid.Value;

        if (!result.ProcessGuidMatched)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.GuidMismatch,
                "직접적인 부모-자식 GUID 관계가 일치하지 않습니다.");
        }

        if (!parent.TimestampUtc.HasValue ||
            !child.TimestampUtc.HasValue)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.MissingEvidence,
                "프로세스 실행 시각이 부족합니다.");
        }

        TimeSpan difference =
            child.TimestampUtc.Value.ToUniversalTime() -
            parent.TimestampUtc.Value.ToUniversalTime();

        result.ExecutionTimeDifference = difference;

        // 자식이 부모보다 먼저 생성된 기록은 별도 분류
        result.ChronologyConsistent =
            difference >= TimeSpan.Zero;

        if (!result.ChronologyConsistent)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.InvalidChronology,
                "자식 프로세스 기록이 부모보다 앞섭니다.");
        }

        if (parent.Status == DynamicEvidenceStatus.Partial ||
            child.Status == DynamicEvidenceStatus.Partial)
        {
            result.Limitations.Add(
                "일부 정보가 누락된 프로세스 증거가 포함되어 있습니다.");
        }

        return Finish(
            result,
            DynamicProcessRelationStatus.LinkedIndicators,
            "컴퓨터, 부모 GUID 및 시간 선후 관계가 일치합니다.");
    }

    // 수집된 증거에서 자식의 직접 부모 후보 검색
    public static DynamicProcessRelationResult FindParent(
        DynamicEvidenceInfo? child,
        IEnumerable<DynamicEvidenceInfo>? evidence)
    {
        var result = CreateResult(null, child);

        if (child is null || evidence is null)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.MissingEvidence,
                "프로세스 증거 목록이 없습니다.");
        }

        if (child.Source != DynamicEvidenceSource.Sysmon ||
            string.IsNullOrWhiteSpace(child.EvidenceId) ||
            !Enum.IsDefined(child.Status))
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.Invalid,
                "자식 프로세스 증거가 유효하지 않습니다.");
        }

        if (child.Status == DynamicEvidenceStatus.AccessRestricted)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.AccessRestricted,
                "자식 프로세스 증거 조회가 제한되었습니다.");
        }

        if (child.Status == DynamicEvidenceStatus.Invalid)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.Invalid,
                "자식 프로세스 증거가 유효하지 않습니다.");
        }

        if (!IsAvailable(child) ||
            !child.RuntimeExecutionObserved ||
            !child.IsHistoricalEvidence ||
            !child.ProcessGuid.HasValue ||
            !child.ParentProcessGuid.HasValue ||
            string.IsNullOrWhiteSpace(child.ComputerName))
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.MissingEvidence,
                "부모 검색에 필요한 자식 프로세스 정보가 부족합니다.");
        }

        if (child.ProcessGuid.Value == Guid.Empty ||
            child.ParentProcessGuid.Value == Guid.Empty ||
            child.ProcessGuid.Value == child.ParentProcessGuid.Value)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.Invalid,
                "자식 프로세스 GUID 관계가 유효하지 않습니다.");
        }

        // 후보가 여러 개면 임의로 하나를 선택하지 않음
        var candidates = evidence
            .Where(item =>
                item is not null &&
                item.Source == DynamicEvidenceSource.Sysmon &&
                IsAvailable(item) &&
                item.RuntimeExecutionObserved &&
                item.IsHistoricalEvidence &&
                item.ProcessGuid == child.ParentProcessGuid &&
                !string.IsNullOrWhiteSpace(item.ComputerName) &&
                string.Equals(
                    item.ComputerName.Trim(),
                    child.ComputerName.Trim(),
                    StringComparison.OrdinalIgnoreCase))
            .Take(2)
            .ToList();

        if (candidates.Count == 0)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.MissingEvidence,
                "수집 범위에서 직접 부모 프로세스를 찾지 못했습니다.");
        }

        if (candidates.Count > 1)
        {
            return Finish(
                result,
                DynamicProcessRelationStatus.Ambiguous,
                "동일한 부모 GUID를 가진 복수의 후보가 존재합니다.");
        }

        return Analyze(candidates[0], child);
    }
}
