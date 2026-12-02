namespace MSIRiskAnalyzer;

// 기존 CustomAction 분석 결과를 MSI 단위로 통합
public static class IntegratedRiskAnalysisEngine
{
    public const int MaxActions = 512;
    public const int MaxTotalEvidence = 32768;

    public static IntegratedRiskAnalysisResult Analyze(
        string msiPath,
        string? productName,
        string? productVersion,
        string? productCode,
        IReadOnlyList<AnalysisResult>? actions,
        bool actionInventoryComplete = false,
        DynamicEvidenceAnalysisResult? dynamicEvidence = null,
        CancellationToken cancellationToken = default)
    {
        var result = new IntegratedRiskAnalysisResult
        {
            MsiPath = msiPath ?? "",
            ProductName = productName ?? "",
            ProductVersion = productVersion ?? "",
            ProductCode = productCode ?? "",
            RuleSetVersion = IntegratedRiskAnalyzer.RuleSetVersion,
            AnalysisStartedUtc = DateTimeOffset.UtcNow,
            InputActionCount = actions?.Count ?? 0,
            ActionInventoryComplete =
                actions != null && actionInventoryComplete
        };

        result.Limitations.Add(
            "통합 위험 판정은 제공된 CustomAction 분석 범위에 한정됩니다.");

        result.Limitations.Add(
            "MSI 경로와 ProductCode 일치는 패키지 콘텐츠의 동일성을 보장하지 않습니다.");

        result.Limitations.Add(
            "CustomAction 목록의 완전성은 호출자가 제공한 분석 범위 정보에 의존합니다.");

        result.Limitations.Add(
            "과거 SYSTEM 실행 관측은 비인가 권한상승 성공을 의미하지 않습니다.");

        result.Limitations.Add(
            "위험 집계 과정에서 MSI 및 CustomAction을 실행하지 않습니다.");

        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            // MSI 경로 및 ProductCode 형식 확인
            if (!IntegratedRiskIdentityMatcher.TryNormalizePath(
                    result.MsiPath,
                    out _) ||
                !Guid.TryParse(result.ProductCode, out var code) ||
                code == Guid.Empty ||
                actions == null)
            {
                result.InvalidInputCount++;
                result.ActionInventoryComplete = false;

                SetDecision(
                    result,
                    IntegratedRiskAnalysisStatus.Invalid,
                    IntegratedRiskStatus.InsufficientEvidence,
                    IntegratedRiskEvidenceLevel.Insufficient,
                    "IRP-001",
                    "MSI 식별 정보 또는 CustomAction 입력 목록이 유효하지 않습니다.");

                return result;
            }

            // 동적 증거의 분석 범위 제한 확인
            if (dynamicEvidence != null)
            {
                if (dynamicEvidence.EvidenceLimitReached ||
                    dynamicEvidence.Evidence.Count >
                        IntegratedRiskEvidenceEvaluator.MaxDynamicEvidence)
                {
                    result.EvidenceLimitReached = true;

                    result.Limitations.Add(
                        "동적 증거 수집 또는 증거 개수 제한에 도달했습니다.");
                }

                if (dynamicEvidence.ComparisonLimitReached)
                {
                    result.ComparisonLimitReached = true;

                    result.Limitations.Add(
                        "동적 증거 비교 횟수 제한에 도달했습니다.");
                }
            }

            // 입력 개수 제한
            int processCount = Math.Min(
                actions.Count,
                MaxActions);

            if (actions.Count > MaxActions)
            {
                result.ActionLimitReached = true;
                result.ActionInventoryComplete = false;

                result.Limitations.Add(
                    $"CustomAction 처리 한도 {MaxActions}개를 초과했습니다.");
            }

            // 동일 이름의 중복 입력을 사전에 확인
            var nameCounts = new Dictionary<string, int>(
                StringComparer.Ordinal);

            for (int i = 0; i < processCount; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var action = actions[i];

                if (action == null ||
                    string.IsNullOrWhiteSpace(action.ActionName))
                {
                    continue;
                }

                if (!nameCounts.TryAdd(action.ActionName, 1))
                {
                    nameCounts[action.ActionName]++;
                }
            }

            // 중복 그룹은 어느 입력이 올바른지 확정하지 않고 제외
            result.DuplicateInputCount = nameCounts.Values
                .Where(x => x > 1)
                .Sum(x => x - 1);

            if (result.DuplicateInputCount > 0)
            {
                result.ActionInventoryComplete = false;

                result.Limitations.Add(
                    "동일 이름의 중복 CustomAction 입력 그룹을 집계에서 제외했습니다.");
            }

            int totalEvidence = 0;

            for (int i = 0; i < processCount; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var action = actions[i];

                // 잘못된 입력과 다른 MSI 경로의 결과 제외
                if (action == null ||
                    string.IsNullOrWhiteSpace(action.ActionName) ||
                    action.ActionName.Any(char.IsControl) ||
                    IntegratedRiskIdentityMatcher.ComparePath(
                        result.MsiPath,
                        action.FilePath) !=
                            IntegratedRiskEvidenceStatus.Satisfied)
                {
                    result.InvalidInputCount++;
                    result.ActionInventoryComplete = false;

                    continue;
                }

                if (nameCounts.TryGetValue(
                        action.ActionName,
                        out int count) &&
                    count > 1)
                {
                    continue;
                }

                // 개별 CustomAction 통합 위험 판정
                IntegratedRiskActionResult actionResult;

                try
                {
                    actionResult = IntegratedRiskAnalyzer.Analyze(
                        action,
                        result.ProductCode,
                        dynamicEvidence);
                }
                catch (Exception ex) when (
                    ex is ArgumentException ||
                    ex is InvalidOperationException ||
                    ex is IOException ||
                    ex is UnauthorizedAccessException)
                {
                    // 개별 분석 실패가 다른 Action의 판정을 막지 않도록 처리
                    actionResult = new IntegratedRiskActionResult
                    {
                        MsiPath = result.MsiPath,
                        ProductCode = result.ProductCode,
                        ActionName = action.ActionName,
                        ActionType = action.ActionType,
                        LegacyRisk = action.Risk,
                        LegacyAclBasedRisk = action.AclBasedRisk,
                        LegacyAcl = action.Acl,
                        LegacyVerification = action.Verification,
                        LegacyAnalysisStatus = action.AnalysisStatus,
                        IsExecutionModeValid = action.IsExecutionModeValid,
                        IsElevatedCandidate = action.IsElevatedCandidate,

                        AnalysisStatus =
                            IntegratedRiskAnalysisStatus.Failed,

                        Risk =
                            IntegratedRiskStatus.InsufficientEvidence,

                        EvidenceLevel =
                            IntegratedRiskEvidenceLevel.Insufficient,

                        ExecutionStatus =
                            IntegratedRiskExecutionStatus.InsufficientEvidence,

                        AppliedRuleId = "IRP-ACTION-FAILED",

                        Reason =
                            "개별 통합 위험 분석을 완료하지 못했습니다."
                    };

                    // 원본 예외 메시지의 민감 정보 노출 방지
                    actionResult.Limitations.Add(
                        $"분석 예외 유형: {ex.GetType().Name}");
                }

                // 전체 증거 개수 제한
                if (actionResult.EvidenceCount >
                    MaxTotalEvidence - totalEvidence)
                {
                    result.EvidenceLimitReached = true;
                    result.ActionInventoryComplete = false;

                    result.Limitations.Add(
                        $"전체 증거 처리 한도 {MaxTotalEvidence}개에 도달했습니다.");

                    break;
                }

                result.Actions.Add(actionResult);

                totalEvidence += actionResult.EvidenceCount;
            }

            // 모든 입력이 결과에 포함됐는지 확인
            if (result.ActionCount != result.InputActionCount ||
                result.InvalidInputCount > 0 ||
                result.DuplicateInputCount > 0 ||
                result.ActionLimitReached)
            {
                result.ActionInventoryComplete = false;
            }

            cancellationToken.ThrowIfCancellationRequested();

            Aggregate(result);

            return result;
        }
        finally
        {
            result.AnalysisCompletedUtc = DateTimeOffset.UtcNow;
        }
    }

    // 개별 위험 판정 결과를 패키지 단위로 집계
    internal static void Aggregate(
        IntegratedRiskAnalysisResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        bool coverageComplete =
            result.ActionInventoryComplete &&
            result.InvalidInputCount == 0 &&
            result.DuplicateInputCount == 0 &&
            !result.ActionLimitReached &&
            !result.EvidenceLimitReached &&
            !result.ComparisonLimitReached &&
            result.ActionCount == result.InputActionCount;

        bool allCompleted =
            coverageComplete &&
            result.ActionCount > 0 &&
            result.CompletedActionCount == result.ActionCount &&
            result.NotAnalyzedCount == 0 &&
            result.InsufficientEvidenceCount == 0 &&
            result.AccessRestrictedActionCount == 0 &&
            result.ConflictingActionCount == 0;

        var analysisStatus = allCompleted
            ? IntegratedRiskAnalysisStatus.Completed
            : IntegratedRiskAnalysisStatus.Partial;

        // 전체 분석 범위와 개별 증거 충족 수준을 구분
        var evidenceLevel =
            IntegratedRiskEvidenceLevel.Partial;

        if (result.ConflictingActionCount > 0)
        {
            evidenceLevel =
                IntegratedRiskEvidenceLevel.Conflicting;
        }
        else if (result.ActionCount == 0 ||
                 result.Actions.All(x =>
                     x.EvidenceLevel ==
                         IntegratedRiskEvidenceLevel.Insufficient ||
                     x.EvidenceLevel ==
                         IntegratedRiskEvidenceLevel.NotEvaluated))
        {
            evidenceLevel =
                IntegratedRiskEvidenceLevel.Insufficient;
        }
        else if (allCompleted &&
                 result.Actions.All(x =>
                     x.EvidenceLevel ==
                         IntegratedRiskEvidenceLevel.Sufficient))
        {
            evidenceLevel =
                IntegratedRiskEvidenceLevel.Sufficient;
        }

        // IRP-002: 목록 확인 완료 및 CustomAction 없음
        if (coverageComplete &&
            result.InputActionCount == 0)
        {
            SetDecision(
                result,
                IntegratedRiskAnalysisStatus.NotApplicable,
                IntegratedRiskStatus.NoRiskIndicatorsObserved,
                IntegratedRiskEvidenceLevel.NotEvaluated,
                "IRP-002",
                "확인된 CustomAction 목록이 비어 있습니다.");

            result.Limitations.Add(
                "CustomAction이 없다는 사실만으로 MSI 전체의 안전성을 보장하지 않습니다.");

            return;
        }

        // IRP-003: 증거가 뒷받침하는 위험 조건 존재
        if (result.SupportedRiskCount > 0)
        {
            SetDecision(
                result,
                analysisStatus,
                IntegratedRiskStatus.SupportedRisk,
                evidenceLevel,
                "IRP-003",
                "위험 조건이 증거로 뒷받침된 CustomAction이 존재합니다.");
        }
        // IRP-004: 잠재적 위험 조건 존재
        else if (result.PotentialRiskCount > 0)
        {
            SetDecision(
                result,
                analysisStatus,
                IntegratedRiskStatus.PotentialRisk,
                evidenceLevel,
                "IRP-004",
                "잠재적 위험 지표가 관측된 CustomAction이 존재합니다.");
        }
        // IRP-005: 추가 검토 대상 존재
        else if (result.ReviewRequiredCount > 0 ||
                 result.ConflictingActionCount > 0)
        {
            SetDecision(
                result,
                analysisStatus,
                IntegratedRiskStatus.ReviewRequired,
                evidenceLevel,
                "IRP-005",
                "추가 검토가 필요한 CustomAction 또는 증거 충돌이 존재합니다.");
        }
        // IRP-006: 입력 범위 누락 또는 판정 증거 부족
        else if (!coverageComplete ||
                 result.ActionCount == 0 ||
                 result.InsufficientEvidenceCount > 0 ||
                 result.NotAnalyzedCount > 0 ||
                 result.AccessRestrictedActionCount > 0 ||
                 result.Actions.Any(x =>
                     x.AnalysisStatus ==
                         IntegratedRiskAnalysisStatus.Invalid ||
                     x.AnalysisStatus ==
                         IntegratedRiskAnalysisStatus.Failed ||
                     x.AnalysisStatus ==
                         IntegratedRiskAnalysisStatus.NotAnalyzed ||
                     x.AnalysisStatus ==
                         IntegratedRiskAnalysisStatus.AccessRestricted))
        {
                        // IRP-006 상세 원인 추적
            result.Limitations.Add(
                $"IRP-006 원인: 전체 범위 미완료={ !coverageComplete }, " +
                $"증거 부족={result.InsufficientEvidenceCount}, " +
                $"미분석={result.NotAnalyzedCount}, " +
                $"접근 제한={result.AccessRestrictedActionCount}");

            foreach (var item in result.Actions.Where(x =>
                x.AnalysisStatus == IntegratedRiskAnalysisStatus.Invalid ||
                x.AnalysisStatus == IntegratedRiskAnalysisStatus.Failed ||
                x.AnalysisStatus == IntegratedRiskAnalysisStatus.NotAnalyzed ||
                x.AnalysisStatus == IntegratedRiskAnalysisStatus.AccessRestricted))
            {
                result.Limitations.Add(
                    $"IRP-006 대상: {item.ActionName}, 상태={item.AnalysisStatus}");
            }
SetDecision(
                result,
                IntegratedRiskAnalysisStatus.Partial,
                IntegratedRiskStatus.InsufficientEvidence,
                evidenceLevel,
                "IRP-006",
                "분석 범위 또는 위험 판정 증거가 충분하지 않습니다.");
        }
        // IRP-007: 모든 Action에서 정적 고권한 후보 미관측
        else if (
            result.NoRiskIndicatorsObservedCount ==
                result.ActionCount &&
            result.Actions.All(x =>
                x.AppliedRuleId == "IR-005" &&
                !x.IsElevatedCandidate &&
                x.IsExecutionModeValid &&
                x.LegacyAnalysisStatus ==
                    ActionAnalysisStatus.Analyzed &&
                x.InvalidEvidenceCount == 0 &&
                x.ConflictingEvidenceCount == 0 &&
                x.Evidence.Any(e =>
                    e.Kind ==
                        IntegratedRiskEvidenceKind.ElevatedExecutionCandidate &&
                    e.Status ==
                        IntegratedRiskEvidenceStatus.NotSatisfied)))
        {
            SetDecision(
                result,
                analysisStatus,
                IntegratedRiskStatus.NoRiskIndicatorsObserved,
                evidenceLevel,
                "IRP-007",
                "확인된 CustomAction 실행 속성에서 고권한 실행 후보가 관측되지 않았습니다.");

            result.Limitations.Add(
                "이 판정은 분석된 실행 속성에 한정되며 안전 판정이 아닙니다.");
        }
        else
        {
            // 정의되지 않은 판정 조합을 안전으로 처리하지 않음
            SetDecision(
                result,
                IntegratedRiskAnalysisStatus.Partial,
                IntegratedRiskStatus.InsufficientEvidence,
                evidenceLevel,
                "IRP-006",
                "전체 위험 상태를 결정할 충분한 판정 근거가 없습니다.");
        }

        if (!coverageComplete)
        {
            result.Limitations.Add(
                "전체 CustomAction 분석 범위가 확인되지 않았습니다.");

            Recommend(
                result,
                "CustomAction 목록과 누락된 분석 대상을 확인하십시오.");
        }

        if (result.ConflictingActionCount > 0)
        {
            Recommend(
                result,
                "충돌한 증거의 대상, 출처 및 수집 시점을 확인하십시오.");
        }

        if (result.AccessRestrictedActionCount > 0)
        {
            Recommend(
                result,
                "접근이 제한된 증거와 현재 사용자 실행 환경을 확인하십시오.");
        }

        if (result.InsufficientEvidenceCount > 0)
        {
            Recommend(
                result,
                "증거가 부족한 CustomAction의 개별 분석 결과를 확인하십시오.");
        }

        // 개별 Action의 추가 검증 권고를 중복 없이 집계
        foreach (var action in result.Actions)
        {
            foreach (var recommendation in action.RecommendedChecks)
            {
                Recommend(result, recommendation);
            }
        }
    }

    private static void SetDecision(
        IntegratedRiskAnalysisResult result,
        IntegratedRiskAnalysisStatus status,
        IntegratedRiskStatus risk,
        IntegratedRiskEvidenceLevel evidenceLevel,
        string ruleId,
        string reason)
    {
        result.Status = status;
        result.Risk = risk;
        result.EvidenceLevel = evidenceLevel;
        result.AppliedRuleId = ruleId;
        result.Reason = reason;
    }

    private static void Recommend(
        IntegratedRiskAnalysisResult result,
        string recommendation)
    {
        if (!string.IsNullOrWhiteSpace(recommendation) &&
            !result.RecommendedChecks.Contains(
                recommendation,
                StringComparer.Ordinal))
        {
            result.RecommendedChecks.Add(recommendation);
        }
    }
}
