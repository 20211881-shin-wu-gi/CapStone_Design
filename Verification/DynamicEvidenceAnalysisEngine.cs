namespace MSIRiskAnalyzer;

// 기존 증거 분석 모듈을 통합하는 읽기 전용 분석 엔진
public static class DynamicEvidenceAnalysisEngine
{
    public static DynamicEvidenceAnalysisResult Analyze(
        IEnumerable<DynamicEvidenceInfo>? evidence,
        int maxEvidence = 20000,
        int maxComparisons = 10000,
        TimeSpan? timeTolerance = null)
    {
        var result = new DynamicEvidenceAnalysisResult
        {
            AnalysisStartedUtc = DateTimeOffset.UtcNow
        };

        result.Limitations.Add(
            "통합 분석은 수집된 증거의 관측 및 비교 결과를 제공합니다.");

        result.Limitations.Add(
            "현재 사용자 쓰기 권한과 과거 SYSTEM 실행은 독립적인 관측입니다.");

        result.Limitations.Add(
            "관리자가 승인한 설치 과정의 SYSTEM 실행은 비인가 권한상승과 구분됩니다.");

        result.Limitations.Add(
            "기존 위험 판정 및 검증 상태를 변경하지 않습니다.");

        TimeSpan tolerance =
            timeTolerance ?? TimeSpan.FromMinutes(2);

        try
        {
            if (maxEvidence < 1 ||
                maxEvidence > 100000 ||
                maxComparisons < 1 ||
                maxComparisons > 100000 ||
                tolerance < TimeSpan.Zero ||
                tolerance > TimeSpan.FromMinutes(10))
            {
                result.Status =
                    DynamicIntegratedAnalysisStatus.Invalid;

                result.Reason =
                    "통합 분석 옵션이 유효하지 않습니다.";

                return result;
            }

            if (evidence is null)
            {
                result.Status =
                    DynamicIntegratedAnalysisStatus.InsufficientEvidence;

                result.Reason =
                    "통합 분석에 사용할 증거가 없습니다.";

                return result;
            }

            CollectEvidence(
                evidence,
                maxEvidence,
                result);

            result.Timeline =
                DynamicEvidenceTimelineAnalyzer.Analyze(
                    result.Evidence);

            AnalyzeProcessRelations(result);

            AnalyzeComparisons(
                result,
                maxComparisons,
                tolerance);

            DetermineStatus(result);

            return result;
        }
        finally
        {
            result.AnalysisEndedUtc =
                DateTimeOffset.UtcNow;
        }
    }

    // 입력 증거 수를 제한하고 중복 식별자를 검사
    private static void CollectEvidence(
        IEnumerable<DynamicEvidenceInfo> evidence,
        int maxEvidence,
        DynamicEvidenceAnalysisResult result)
    {
        var seen = new HashSet<string>(
            StringComparer.Ordinal);

        foreach (DynamicEvidenceInfo item in evidence)
        {
            if (result.InputCount >= maxEvidence)
            {
                result.EvidenceLimitReached = true;
                break;
            }

            result.InputCount++;

            if (item is null ||
                string.IsNullOrWhiteSpace(item.EvidenceId) ||
                item.Source == DynamicEvidenceSource.Unknown ||
                !Enum.IsDefined(item.Source) ||
                !Enum.IsDefined(item.Status))
            {
                result.InvalidInputCount++;
                continue;
            }

            if (!seen.Add(item.EvidenceId))
            {
                result.DuplicateInputCount++;
                continue;
            }

            result.Evidence.Add(item);
        }

        if (result.EvidenceLimitReached)
        {
            result.Limitations.Add(
                "최대 입력 증거 수에 도달하여 일부 증거를 제외했습니다.");
        }

        if (result.InvalidInputCount > 0)
        {
            result.Limitations.Add(
                "유효하지 않은 입력 증거를 제외했습니다.");
        }

        if (result.DuplicateInputCount > 0)
        {
            result.Limitations.Add(
                "중복 증거 식별자가 발견되어 최초 항목만 유지했습니다.");
        }
    }

    // 동일 컴퓨터와 ProcessGuid 기준으로 부모 후보를 색인
    private static void AnalyzeProcessRelations(
        DynamicEvidenceAnalysisResult result)
    {
        var processes = result.Evidence
            .Where(x =>
                x.Source == DynamicEvidenceSource.Sysmon &&
                x.RuntimeExecutionObserved &&
                x.IsHistoricalEvidence &&
                (x.Status == DynamicEvidenceStatus.Available ||
                 x.Status == DynamicEvidenceStatus.Partial))
            .ToList();

        var index = processes
            .Where(x =>
                x.ProcessGuid.HasValue &&
                x.ProcessGuid.Value != Guid.Empty &&
                !string.IsNullOrWhiteSpace(x.ComputerName))
            .GroupBy(x => (
                Computer: x.ComputerName.Trim().ToUpperInvariant(),
                Guid: x.ProcessGuid!.Value))
            .ToDictionary(
                group => group.Key,
                group => group.ToList());

        foreach (DynamicEvidenceInfo child in processes)
        {
            IReadOnlyList<DynamicEvidenceInfo> candidates =
                Array.Empty<DynamicEvidenceInfo>();

            if (child.ParentProcessGuid.HasValue &&
                !string.IsNullOrWhiteSpace(child.ComputerName))
            {
                var key = (
                    Computer:
                        child.ComputerName.Trim().ToUpperInvariant(),

                    Guid:
                        child.ParentProcessGuid.Value);

                if (index.TryGetValue(
                    key,
                    out var matches))
                {
                    candidates = matches;
                }
            }

            result.ProcessRelations.Add(
                DynamicProcessRelationAnalyzer.FindParent(
                    child,
                    candidates));
        }

        result.Limitations.Add(
            "프로세스 관계는 수집된 생성 기록 범위에서만 분석했습니다.");
    }

    // 비교 가능한 증거 출처끼리만 분석
    private static void AnalyzeComparisons(
        DynamicEvidenceAnalysisResult result,
        int maxComparisons,
        TimeSpan tolerance)
    {
        var groups = result.Evidence
            .Where(x =>
                x.Source != DynamicEvidenceSource.Sysmon ||
                x.RuntimeExecutionObserved)
            .GroupBy(x => x.Source)
            .OrderBy(x => x.Key)
            .Select(x => new
            {
                Source = x.Key,
                Items = x.ToList()
            })
            .ToList();

        for (int i = 0; i < groups.Count; i++)
        {
            for (int j = i + 1; j < groups.Count; j++)
            {
                var firstGroup = groups[i];
                var secondGroup = groups[j];

                if (!DynamicEvidenceComparisonPolicy.CanCompare(
                    firstGroup.Source,
                    secondGroup.Source))
                {
                    continue;
                }

                foreach (DynamicEvidenceInfo first in
                    firstGroup.Items)
                {
                    foreach (DynamicEvidenceInfo second in
                        secondGroup.Items)
                    {
                        if (result.Comparisons.Count >=
                            maxComparisons)
                        {
                            result.ComparisonLimitReached = true;

                            result.Limitations.Add(
                                "최대 증거 비교 횟수에 도달했습니다.");

                            return;
                        }

                        result.Comparisons.Add(
                            DynamicEvidenceComparisonPolicy.Compare(
                                first,
                                second,
                                tolerance));
                    }
                }
            }
        }
    }

    // 통합 분석 수행 상태와 위험 판정을 구분
    private static void DetermineStatus(
        DynamicEvidenceAnalysisResult result)
    {
        int usableCount =
            result.AvailableEvidenceCount +
            result.PartialEvidenceCount;

        if (usableCount == 0)
        {
            if (result.AccessRestrictedCount > 0)
            {
                result.Status =
                    DynamicIntegratedAnalysisStatus.AccessRestricted;

                result.Reason =
                    "분석 가능한 증거가 없으며 일부 증거의 조회가 제한되었습니다.";
            }
            else
            {
                result.Status =
                    DynamicIntegratedAnalysisStatus.InsufficientEvidence;

                result.Reason =
                    "통합 분석에 사용할 수 있는 증거가 부족합니다.";
            }

            return;
        }

        int usableSourceCount = result.Evidence
            .Where(x =>
                x.Status == DynamicEvidenceStatus.Available ||
                x.Status == DynamicEvidenceStatus.Partial)
            .Select(x => x.Source)
            .Distinct()
            .Count();

        if (usableSourceCount < 2 ||
            result.RuntimeObservationCount == 0)
        {
            result.Status =
                DynamicIntegratedAnalysisStatus.InsufficientEvidence;

            result.Reason =
                "복수 증거 출처 또는 과거 실행 관측 기록이 부족합니다.";

            return;
        }

        bool incomplete =
            result.EvidenceLimitReached ||
            result.ComparisonLimitReached ||
            result.InvalidInputCount > 0 ||
            result.DuplicateInputCount > 0 ||
            result.PartialEvidenceCount > 0 ||
            result.AccessRestrictedCount > 0 ||
            result.FailedEvidenceCount > 0 ||
            result.Evidence.Any(x =>
                x.Status != DynamicEvidenceStatus.Available) ||
            result.Comparisons.Any(x =>
                x.Status == DynamicEvidenceAnalysisStatus.Invalid ||
                x.Status == DynamicEvidenceAnalysisStatus.AccessRestricted);

        if (incomplete)
        {
            result.Status =
                DynamicIntegratedAnalysisStatus.Partial;

            result.Reason =
                "통합 분석을 수행했으나 일부 증거 또는 수집 범위에 제한이 있습니다.";
        }
        else
        {
            result.Status =
                DynamicIntegratedAnalysisStatus.Completed;

            result.Reason =
                "제공된 증거에 대한 통합 분석 처리를 완료했습니다.";
        }

        result.Limitations.Add(
            "Completed는 분석 처리 완료 상태이며 실행 세션 검증 성공을 의미하지 않습니다.");
    }
}
