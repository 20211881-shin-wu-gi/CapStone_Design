namespace MSIRiskAnalyzer;

// 개별 CustomAction에 대한 규칙 기반 통합 위험 판정
public static class IntegratedRiskAnalyzer
{
    public const string RuleSetVersion = "1.0.0";

    public static IntegratedRiskActionResult Analyze(
        AnalysisResult action,
        string? productCode = null,
        DynamicEvidenceAnalysisResult? dynamicEvidence = null)
    {
        ArgumentNullException.ThrowIfNull(action);

        // 기존 분석 결과를 구조화된 판정 증거로 변환
        var result = IntegratedRiskEvidenceEvaluator.Evaluate(
            action,
            productCode,
            dynamicEvidence);

        ApplyRules(result);

        return result;
    }

    // 위험 판정과 실행 증거 상태를 독립적으로 평가
    internal static void ApplyRules(
        IntegratedRiskActionResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        result.RecommendedChecks.Clear();

        EvaluateExecutionStatus(result);
        EvaluateEvidenceLevel(result);

        // IR-001: 잘못된 입력 또는 증거
        if (result.InvalidEvidenceCount > 0 ||
            string.IsNullOrWhiteSpace(result.ActionName) ||
            !IntegratedRiskIdentityMatcher.TryNormalizePath(
                result.MsiPath,
                out _))
        {
            SetDecision(
                result,
                IntegratedRiskStatus.InsufficientEvidence,
                "IR-001",
                "잘못되었거나 유효성을 확인할 수 없는 분석 입력이 존재합니다.",
                IntegratedRiskAnalysisStatus.Invalid);

            Recommend(
                result,
                "MSI 및 CustomAction 식별 정보와 원본 증거를 확인하십시오.");

            return;
        }

        // IR-002: 현재 분석 대상에 연결된 증거의 충돌
        if (result.ConflictingEvidenceCount > 0)
        {
            SetDecision(
                result,
                IntegratedRiskStatus.ReviewRequired,
                "IR-002",
                "관련 증거 사이에 충돌이 존재하여 위험 조건을 확정할 수 없습니다.",
                IntegratedRiskAnalysisStatus.Partial);

            Recommend(
                result,
                "충돌한 증거의 대상 경로, 수집 시각 및 출처를 확인하십시오.");

            return;
        }

        // IR-003: 필수 정적 분석 증거 부족
        if (!HasSatisfied(
            result,
            IntegratedRiskEvidenceKind.StaticAnalysisAvailable))
        {
            SetDecision(
                result,
                IntegratedRiskStatus.InsufficientEvidence,
                "IR-003",
                "CustomAction 정적 분석 결과가 충분하지 않습니다.",
                IntegratedRiskAnalysisStatus.Partial);

            Recommend(
                result,
                "CustomAction 테이블과 실행 속성을 다시 분석하십시오.");

            return;
        }

        // IR-004: 실행 모드 유효성 확인 실패
        if (!result.IsExecutionModeValid ||
            !HasSatisfied(
                result,
                IntegratedRiskEvidenceKind.ExecutionModeValid))
        {
            SetDecision(
                result,
                IntegratedRiskStatus.ReviewRequired,
                "IR-004",
                "CustomAction 실행 모드의 유효성이 확인되지 않았습니다.",
                IntegratedRiskAnalysisStatus.Partial);

            Recommend(
                result,
                "CustomAction Type과 실행 플래그 조합을 확인하십시오.");

            return;
        }

        // 고권한 실행 후보 증거
        bool elevatedCandidate =
            result.IsElevatedCandidate &&
            HasSatisfied(
                result,
                IntegratedRiskEvidenceKind.ElevatedExecutionCandidate);

        // IR-005: 고권한 실행 후보가 명시적으로 관측되지 않음
        if (!result.IsElevatedCandidate &&
            HasNotSatisfied(
                result,
                IntegratedRiskEvidenceKind.ElevatedExecutionCandidate))
        {
            // 과거 SYSTEM 실행 기록이 있다면 추가 검토
            if (result.ExecutionStatus ==
                IntegratedRiskExecutionStatus.HistoricalSystemExecutionObserved)
            {
                SetDecision(
                    result,
                    IntegratedRiskStatus.ReviewRequired,
                    "IR-002",
                    "정적 실행 후보 판정과 과거 SYSTEM 실행 관측을 추가 검토해야 합니다.",
                    IntegratedRiskAnalysisStatus.Partial);

                Recommend(
                    result,
                    "정적 실행 속성과 실제 실행 세션의 관계를 확인하십시오.");

                return;
            }

            SetDecision(
                result,
                IntegratedRiskStatus.NoRiskIndicatorsObserved,
                "IR-005",
                "분석된 CustomAction 실행 속성에서 고권한 실행 후보가 관측되지 않았습니다.",
                IntegratedRiskAnalysisStatus.Partial);

            result.Limitations.Add(
                "현재 판정은 해당 CustomAction의 실행 속성에 한정되며 MSI 전체의 안전성을 보장하지 않습니다.");

            return;
        }

        // 고권한 실행 후보 여부가 불명확한 경우
        if (!elevatedCandidate)
        {
            SetDecision(
                result,
                IntegratedRiskStatus.InsufficientEvidence,
                "IR-003",
                "고권한 실행 후보 여부를 확인할 증거가 부족합니다.",
                IntegratedRiskAnalysisStatus.Partial);

            Recommend(
                result,
                "실행 속성 분류 결과를 다시 확인하십시오.");

            return;
        }

        // IR-006: 실행 대상 경로가 불명확한 경우
        var resolvedTargets = result.Evidence
            .Where(x =>
                x.Kind ==
                    IntegratedRiskEvidenceKind.TargetPathResolved &&
                x.ConditionSatisfied &&
                !x.IsEstimatedPath &&
                IntegratedRiskIdentityMatcher.TryNormalizePath(
                    x.TargetPath,
                    out _))
            .ToList();

        if (resolvedTargets.Count != 1)
        {
            SetDecision(
                result,
                IntegratedRiskStatus.ReviewRequired,
                "IR-006",
                "고권한 실행 후보이지만 단일 실행 대상 경로가 충분히 확인되지 않았습니다.",
                IntegratedRiskAnalysisStatus.Partial);

            Recommend(
                result,
                "실제 실행 파일과 참조 리소스의 경로를 확인하십시오.");

            return;
        }

        string targetPath = resolvedTargets[0].TargetPath;

        // 정적 ACL 지표는 실제 쓰기 가능 여부와 구분
        bool staticWritable =
            result.Evidence.Any(x =>
                x.Kind ==
                    IntegratedRiskEvidenceKind.StaticWritableIndicator &&
                x.Source ==
                    IntegratedRiskEvidenceSource.AclAnalysis &&
                x.ConditionSatisfied &&
                SameTarget(targetPath, x.TargetPath));

        // 실제 쓰기 접근 관측은 동일 대상의 결과만 사용
        bool effectiveWrite =
            result.Evidence.Any(x =>
                x.Kind ==
                    IntegratedRiskEvidenceKind.EffectiveWriteAccess &&
                x.Source ==
                    IntegratedRiskEvidenceSource.EffectiveAccess &&
                x.ConditionSatisfied &&
                x.TargetIdentityLinked &&
                !x.IsEstimatedPath &&
                !x.IsHistoricalEvidence &&
                SameTarget(targetPath, x.TargetPath));

        // 일반 사용자 환경과 실제 쓰기 관측을
        // 동일한 원본 증거로 연결할 수 있는지 확인
        bool linkedStandardUserWrite =
            HasLinkedStandardUserWrite(result, targetPath);

        // IR-009: 일반 사용자 쓰기 접근 및 대상 연관성 충족
        if (effectiveWrite &&
            linkedStandardUserWrite &&
            result.AllRequiredConditionsSatisfied)
        {
            SetDecision(
                result,
                IntegratedRiskStatus.SupportedRisk,
                "IR-009",
                "고권한 실행 후보와 동일 대상에 대한 일반 사용자 쓰기 접근 조건이 증거로 뒷받침됩니다.",
                IntegratedRiskAnalysisStatus.Partial);

            result.EvidenceLevel =
                IntegratedRiskEvidenceLevel.Sufficient;

            Recommend(
                result,
                "실제 설치 세션의 실행 조건 및 대상 객체 연관성을 추가 확인하십시오.");

            return;
        }

        // IR-008: 실제 쓰기 접근 관측은 있으나 사용자 환경 연결 부족
        if (effectiveWrite)
        {
            SetDecision(
                result,
                IntegratedRiskStatus.PotentialRisk,
                "IR-008",
                "고권한 실행 후보와 동일 경로의 쓰기 접근 관측이 존재하지만 일반 사용자 환경의 충분한 연결 증거가 부족합니다.",
                IntegratedRiskAnalysisStatus.Partial);

            Recommend(
                result,
                "일반 사용자 토큰과 대상별 접근 검사 결과를 연결하십시오.");

            return;
        }

        // IR-007: 정적 ACL 쓰기 가능 지표
        if (staticWritable)
        {
            SetDecision(
                result,
                IntegratedRiskStatus.PotentialRisk,
                "IR-007",
                "고권한 실행 후보와 동일 경로의 정적 ACL 쓰기 가능 지표가 관측되었습니다.",
                IntegratedRiskAnalysisStatus.Partial);

            Recommend(
                result,
                "일반 사용자 환경에서 대상의 유효 접근 권한을 확인하십시오.");

            return;
        }

        // IR-010: 고권한 실행 후보이나 쓰기 증거 부족
        SetDecision(
            result,
            IntegratedRiskStatus.ReviewRequired,
            "IR-010",
            "고권한 실행 후보가 존재하지만 동일 대상에 대한 쓰기 가능 증거가 충분하지 않습니다.",
            IntegratedRiskAnalysisStatus.Partial);

        Recommend(
            result,
            "대상 파일 및 상위 디렉터리의 ACL과 유효 접근 권한을 확인하십시오.");
    }

    // 일반 사용자 환경과 쓰기 접근 관측의 원본 연결 확인
    private static bool HasLinkedStandardUserWrite(
        IntegratedRiskActionResult result,
        string targetPath)
    {
        var writes = result.Evidence.Where(x =>
            x.Kind ==
                IntegratedRiskEvidenceKind.EffectiveWriteAccess &&
            x.Source ==
                IntegratedRiskEvidenceSource.EffectiveAccess &&
            x.ConditionSatisfied &&
            x.PackageIdentityLinked &&
            x.ActionIdentityLinked &&
            x.TargetIdentityLinked &&
            !x.IsHistoricalEvidence &&
            !x.IsEstimatedPath &&
            x.SourceReference == "DetailedAclResult" &&
            !string.IsNullOrWhiteSpace(x.SourceEvidenceId) &&
            SameTarget(targetPath, x.TargetPath));

        foreach (var write in writes)
        {
            bool linkedContext = result.Evidence.Any(x =>
                x.Kind ==
                    IntegratedRiskEvidenceKind.StandardUserContext &&
                x.Source ==
                    IntegratedRiskEvidenceSource.EffectiveAccess &&
                x.ConditionSatisfied &&
                x.PackageIdentityLinked &&
                x.ActionIdentityLinked &&
                x.TargetIdentityLinked &&
                !x.IsHistoricalEvidence &&
                !x.IsEstimatedPath &&
                x.SourceReference == "DetailedAclResult" &&
                string.Equals(
                    x.SourceEvidenceId,
                    write.SourceEvidenceId,
                    StringComparison.Ordinal) &&
                SameTarget(targetPath, x.TargetPath));

            if (linkedContext)
                return true;
        }

        return false;
    }

    // 실행 기록은 위험 조건과 별도로 평가
    private static void EvaluateExecutionStatus(
        IntegratedRiskActionResult result)
    {
        var historical = result.Evidence
            .Where(x =>
                x.Kind ==
                    IntegratedRiskEvidenceKind.HistoricalExecution ||
                x.Kind ==
                    IntegratedRiskEvidenceKind.HistoricalSystemExecution)
            .ToList();

        if (historical.Any(x => x.HasConflict))
        {
            result.ExecutionStatus =
                IntegratedRiskExecutionStatus.Conflicting;

            return;
        }

        bool linkedSystem = historical.Any(x =>
            x.Kind ==
                IntegratedRiskEvidenceKind.HistoricalSystemExecution &&
            IsLinkedHistoricalObservation(x));

        if (linkedSystem)
        {
            result.ExecutionStatus =
                IntegratedRiskExecutionStatus.HistoricalSystemExecutionObserved;

            return;
        }

        bool linkedExecution = historical.Any(x =>
            x.Kind ==
                IntegratedRiskEvidenceKind.HistoricalExecution &&
            IsLinkedHistoricalObservation(x));

        if (linkedExecution)
        {
            result.ExecutionStatus =
                IntegratedRiskExecutionStatus.HistoricalExecutionObserved;

            return;
        }

        if (historical.Any(x =>
            x.Status ==
                IntegratedRiskEvidenceStatus.AccessRestricted))
        {
            result.ExecutionStatus =
                IntegratedRiskExecutionStatus.AccessRestricted;

            return;
        }

        // 실행 기록이 없다는 이유로 실행되지 않았다고 판단하지 않음
        result.ExecutionStatus =
            IntegratedRiskExecutionStatus.InsufficientEvidence;
    }

    private static bool IsLinkedHistoricalObservation(
        IntegratedRiskEvidence evidence)
    {
        return evidence.ConditionSatisfied &&
            evidence.PackageIdentityLinked &&
            evidence.ActionIdentityLinked &&
            evidence.TargetIdentityLinked &&
            evidence.IsHistoricalEvidence &&
            !evidence.IsEstimatedPath &&
            evidence.ObservedAtUtc.HasValue &&
            !string.IsNullOrWhiteSpace(
                evidence.SourceEvidenceId) &&
            (evidence.Source ==
                IntegratedRiskEvidenceSource.Canary ||
             evidence.Source ==
                IntegratedRiskEvidenceSource.Sysmon ||
             evidence.Source ==
                IntegratedRiskEvidenceSource.MsiLog);
    }

    // 증거 충족 수준은 단순 증거 개수로 결정하지 않음
    private static void EvaluateEvidenceLevel(
        IntegratedRiskActionResult result)
    {
        if (result.ConflictingEvidenceCount > 0)
        {
            result.EvidenceLevel =
                IntegratedRiskEvidenceLevel.Conflicting;

            return;
        }

        if (result.InvalidEvidenceCount > 0 ||
            !HasSatisfied(
                result,
                IntegratedRiskEvidenceKind.StaticAnalysisAvailable))
        {
            result.EvidenceLevel =
                IntegratedRiskEvidenceLevel.Insufficient;

            return;
        }

        // 완전한 위험 조건 연결 전까지 Partial 유지
        result.EvidenceLevel =
            IntegratedRiskEvidenceLevel.Partial;
    }

    private static bool HasSatisfied(
        IntegratedRiskActionResult result,
        IntegratedRiskEvidenceKind kind)
    {
        return result.Evidence.Any(x =>
            x.Kind == kind &&
            x.Status ==
                IntegratedRiskEvidenceStatus.Satisfied);
    }

    private static bool HasNotSatisfied(
        IntegratedRiskActionResult result,
        IntegratedRiskEvidenceKind kind)
    {
        return result.Evidence.Any(x =>
            x.Kind == kind &&
            x.Status ==
                IntegratedRiskEvidenceStatus.NotSatisfied);
    }

    private static bool SameTarget(
        string expected,
        string observed)
    {
        return IntegratedRiskIdentityMatcher.ComparePath(
            expected,
            observed) ==
                IntegratedRiskEvidenceStatus.Satisfied;
    }

    private static void SetDecision(
        IntegratedRiskActionResult result,
        IntegratedRiskStatus risk,
        string ruleId,
        string reason,
        IntegratedRiskAnalysisStatus analysisStatus)
    {
        result.Risk = risk;
        result.AppliedRuleId = ruleId;
        result.Reason = reason;
        result.AnalysisStatus = analysisStatus;
    }

    private static void Recommend(
        IntegratedRiskActionResult result,
        string recommendation)
    {
        if (!result.RecommendedChecks.Contains(
            recommendation,
            StringComparer.Ordinal))
        {
            result.RecommendedChecks.Add(recommendation);
        }
    }
}
