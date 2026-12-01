namespace MSIRiskAnalyzer;

// 서로 비교 가능한 의미를 가진 증거 필드만 선택
public static class DynamicEvidenceComparisonPolicy
{
    public static bool CanCompare(
        DynamicEvidenceSource first,
        DynamicEvidenceSource second)
    {
        return GetAllowedKinds(first, second).Count > 0;
    }

    private static HashSet<DynamicCorrelationKind> GetAllowedKinds(
        DynamicEvidenceSource first,
        DynamicEvidenceSource second)
    {
        var kinds = new HashSet<DynamicCorrelationKind>();

        bool HasPair(
            DynamicEvidenceSource a,
            DynamicEvidenceSource b)
        {
            return (first == a && second == b) ||
                   (first == b && second == a);
        }

        // 정적 MSI 분석과 MSI 실행 로그의 패키지 정보 비교
        if (HasPair(
            DynamicEvidenceSource.MsiStaticAnalysis,
            DynamicEvidenceSource.MsiLog))
        {
            kinds.Add(DynamicCorrelationKind.MsiPath);
            kinds.Add(DynamicCorrelationKind.ProductCode);
        }

        // 현재 분석 문맥의 MSI 및 CustomAction 정보 비교
        if (HasPair(
                DynamicEvidenceSource.MsiStaticAnalysis,
                DynamicEvidenceSource.AclAnalysis) ||
            HasPair(
                DynamicEvidenceSource.MsiStaticAnalysis,
                DynamicEvidenceSource.EffectiveAccess) ||
            HasPair(
                DynamicEvidenceSource.AclAnalysis,
                DynamicEvidenceSource.EffectiveAccess))
        {
            kinds.Add(DynamicCorrelationKind.MsiPath);
            kinds.Add(DynamicCorrelationKind.ActionName);
            kinds.Add(DynamicCorrelationKind.TargetPath);
        }

        // 정적 분석 또는 현재 접근 대상과 Canary 기록 비교
        if (HasPair(
                DynamicEvidenceSource.MsiStaticAnalysis,
                DynamicEvidenceSource.Canary) ||
            HasPair(
                DynamicEvidenceSource.AclAnalysis,
                DynamicEvidenceSource.Canary) ||
            HasPair(
                DynamicEvidenceSource.EffectiveAccess,
                DynamicEvidenceSource.Canary))
        {
            kinds.Add(DynamicCorrelationKind.TargetPath);
        }

        // Sysmon과 Canary는 시간 및 계정 지표만 비교
        // 프로세스 이미지와 스크립트 경로는 직접 비교하지 않음
        if (HasPair(
            DynamicEvidenceSource.Sysmon,
            DynamicEvidenceSource.Canary))
        {
            kinds.Add(DynamicCorrelationKind.Timestamp);
            kinds.Add(DynamicCorrelationKind.ExecutionUser);
        }

        return kinds;
    }

    public static DynamicPolicyComparisonResult Compare(
        DynamicEvidenceInfo first,
        DynamicEvidenceInfo second,
        TimeSpan? timeTolerance = null)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);

        var result = new DynamicPolicyComparisonResult
        {
            FirstEvidenceId = first.EvidenceId,
            SecondEvidenceId = second.EvidenceId,
            FirstSource = first.Source,
            SecondSource = second.Source
        };

        var allowedKinds = GetAllowedKinds(
            first.Source,
            second.Source);

        if (allowedKinds.Count == 0)
        {
            result.Status =
                DynamicEvidenceAnalysisStatus.NotAnalyzed;

            result.Reason =
                "직접 비교할 수 있는 증거 유형이 아닙니다.";

            return result;
        }

        // Sysmon 수집 상태 및 일반 파일 이벤트 제외
        if ((first.Source == DynamicEvidenceSource.Sysmon &&
             !first.RuntimeExecutionObserved) ||
            (second.Source == DynamicEvidenceSource.Sysmon &&
             !second.RuntimeExecutionObserved))
        {
            result.Status =
                DynamicEvidenceAnalysisStatus.NotAnalyzed;

            result.Reason =
                "개별 프로세스 생성 관측 기록이 아닙니다.";

            return result;
        }

        var raw = DynamicEvidenceCorrelationAnalyzer.Compare(
            first,
            second,
            timeTolerance);

        // 비교 엔진의 입력 및 수집 상태 오류는 그대로 유지
        if (raw.Checks.Count == 0)
        {
            result.Status = raw.Status;
            result.Reason = raw.Reason;
            result.Limitations.AddRange(raw.Limitations);
            return result;
        }

        // 비교 정책에 해당하는 필드만 결과에 반영
        foreach (DynamicCorrelationCheck check in raw.Checks)
        {
            if (allowedKinds.Contains(check.Kind))
            {
                result.Checks.Add(check);
            }
        }

        result.Limitations.AddRange(raw.Limitations);

        result.Limitations.Add(
            "증거 종류별 비교 정책에 따라 일부 필드를 제외했습니다.");

        result.Limitations.Add(
            "서로 다른 CustomAction 또는 대상 경로의 차이는 정상일 수 있습니다.");

        if (first.IsHistoricalEvidence !=
            second.IsHistoricalEvidence)
        {
            result.Limitations.Add(
                "현재 분석 정보와 과거 실행 기록의 비교이며 동시점 검증이 아닙니다.");
        }

        if (first.Source == DynamicEvidenceSource.Sysmon ||
            second.Source == DynamicEvidenceSource.Sysmon)
        {
            result.Limitations.Add(
                "시간 및 계정의 일치는 동일 프로세스 또는 MSI 실행 세션을 확정하지 않습니다.");
        }

        if (result.Checks.Any(x =>
            x.Status == DynamicCorrelationStatus.InvalidEvidence))
        {
            result.Status =
                DynamicEvidenceAnalysisStatus.Invalid;

            result.Reason =
                "비교 가능한 필드에 유효하지 않은 값이 있습니다.";
        }
        else if (result.MismatchCount > 0)
        {
            result.Status =
                DynamicEvidenceAnalysisStatus.ConflictingIndicators;

            result.Reason =
                "선택된 비교 필드에서 값의 차이가 확인되었습니다.";
        }
        else if (result.MatchCount > 0)
        {
            result.Status =
                DynamicEvidenceAnalysisStatus.ConsistentIndicators;

            result.Reason =
                "선택된 비교 필드의 일부 값이 일치합니다.";
        }
        else
        {
            result.Status =
                DynamicEvidenceAnalysisStatus.InsufficientEvidence;

            result.Reason =
                "비교 가능한 필드의 정보가 부족합니다.";
        }

        return result;
    }
}
