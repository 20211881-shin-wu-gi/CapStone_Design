using System.Text.Json;
using System.Text.Json.Serialization;

namespace MSIRiskAnalyzer;

// 기존 분석 결과를 변경하지 않고 AI 입력을 생성
public static class AiAnalysisInputBuilder
{
    // 초기 모델의 입력 크기를 제한하기 위한 기본값
    public const int MaxActions = AiInputSelectionPolicy.MaxActions;

    public const int MaxEvidencePerAction = AiInputSelectionPolicy.MaxEvidencePerAction;

    private static readonly JsonSerializerOptions JsonOptions =
        new()
        {
            WriteIndented = false,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            Converters =
            {
                new JsonStringEnumConverter()
            }
        };

    public static AiAnalysisInput Build(
        IntegratedRiskAnalysisResult source)
    {
        ArgumentNullException.ThrowIfNull(source);

        // 원본 Action 번호를 부여한 뒤 중요도에 따라 선택
        var selectedActions = source.Actions
            .Select((action, index) => new
            {
                Action = action,
                OriginalIndex = index
            })
            .OrderBy(x =>
                AiInputSelectionPolicy.GetActionPriority(x.Action))
            .ThenBy(x => x.OriginalIndex)
            .Take(MaxActions)
            .ToArray();

        var evidenceSelection =
            AiInputSelectionPolicy.SelectEvidence(
                selectedActions.Select(x => x.Action).ToArray());

        var actions = selectedActions
            .Select((item, index) =>
                BuildAction(
                    item.Action,
                    item.OriginalIndex + 1,
                    evidenceSelection.TryGetValue(index, out var indices)
                        ? indices
                        : Array.Empty<int>()))
            .ToArray();

        int includedEvidence =
            actions.Sum(x => x.Evidence.Count);

        int totalEvidence =
            source.Actions.Sum(x => x.EvidenceCount);

        int omittedActions =
            Math.Max(0, source.ActionCount - actions.Length);

        int omittedEvidence =
            Math.Max(0, totalEvidence - includedEvidence);

        bool selectionLimited =
            omittedActions > 0 ||
            omittedEvidence > 0 ||
            actions.Any(x => x.EvidenceTruncated);

        return new AiAnalysisInput
        {
            AnalysisId = NormalizeAnalysisId(
                source.AnalysisId),

            RuleSetVersion = NormalizeVersion(
                source.RuleSetVersion),

            AnalysisStatus = source.Status,
            Risk = source.Risk,
            EvidenceLevel = source.EvidenceLevel,

            AppliedRuleId = NormalizeRuleId(
                source.AppliedRuleId),

            InputActionCount = source.InputActionCount,
            AnalyzedActionCount = source.ActionCount,

            SupportedRiskCount = source.SupportedRiskCount,
            PotentialRiskCount = source.PotentialRiskCount,
            ReviewRequiredCount = source.ReviewRequiredCount,

            InsufficientEvidenceCount =
                source.InsufficientEvidenceCount,

            NoRiskIndicatorsObservedCount =
                source.NoRiskIndicatorsObservedCount,

            AccessRestrictedActionCount =
                source.AccessRestrictedActionCount,

            ConflictingActionCount =
                source.ConflictingActionCount,

            ActionInventoryComplete =
                source.ActionInventoryComplete,

            AllActionsAnalyzed =
                source.AllActionsAnalyzed,

            SourceActionLimitReached =
                source.ActionLimitReached,

            SourceEvidenceLimitReached =
                source.EvidenceLimitReached,

            InputTruncated = selectionLimited,

            SelectionPolicyVersion =
                AiInputSelectionPolicy.PolicyVersion,

            IncludedActionCount = actions.Length,

            OmittedActionCount = omittedActions,

            IncludedEvidenceCount = includedEvidence,

            OmittedEvidenceCount = omittedEvidence,

            SelectionLimitReached = selectionLimited,

            UnauthorizedPrivilegeEscalationVerified =
                source.UnauthorizedPrivilegeEscalationVerified,

            ExecutionSessionVerified =
                source.ExecutionSessionVerified,

            EvidenceAuthenticityVerified =
                source.EvidenceAuthenticityVerified,

            LegacyRiskVerdictChanged =
                source.LegacyRiskVerdictChanged,

            PackageExecuted = source.PackageExecuted,

            Actions = Array.AsReadOnly(actions)
        };
    }

    private static AiActionInput BuildAction(
        IntegratedRiskActionResult source,
        int actionIndex,
        IReadOnlyList<int> evidenceIndices)
    {
        // 원본 CustomAction 이름을 전송하지 않음
        string reference = $"A{actionIndex:D3}";

        // 선별 후에도 원본 증거 번호를 유지
        var evidence = evidenceIndices
            .Select(index =>
                BuildEvidence(
                    source.Evidence[index],
                    $"{reference}-E{index + 1:D3}"))
            .ToArray();

        return new AiActionInput
        {
            ActionReference = reference,

            ActionType = source.ActionType,

            LegacyRisk = source.LegacyRisk,
            LegacyAclBasedRisk = source.LegacyAclBasedRisk,
            LegacyAcl = source.LegacyAcl,
            LegacyVerification = source.LegacyVerification,

            AnalysisStatus = source.AnalysisStatus,
            Risk = source.Risk,
            EvidenceLevel = source.EvidenceLevel,
            ExecutionStatus = source.ExecutionStatus,

            AppliedRuleId = NormalizeRuleId(
                source.AppliedRuleId),

            IsExecutionModeValid =
                source.IsExecutionModeValid,

            IsElevatedCandidate =
                source.IsElevatedCandidate,

            EvidenceCount = source.EvidenceCount,

            RequiredEvidenceCount =
                source.RequiredEvidenceCount,

            UnsatisfiedRequiredEvidenceCount =
                source.UnsatisfiedRequiredEvidenceCount,

            AccessRestrictedEvidenceCount =
                source.AccessRestrictedEvidenceCount,

            ConflictingEvidenceCount =
                source.ConflictingEvidenceCount,

            AllRequiredConditionsSatisfied =
                source.AllRequiredConditionsSatisfied,

            EvidenceTruncated =
                source.EvidenceCount > evidence.Length,

            IncludedEvidenceCount = evidence.Length,

            OmittedEvidenceCount =
                Math.Max(0, source.EvidenceCount - evidence.Length),

            Evidence = Array.AsReadOnly(evidence)
        };
    }

    private static AiEvidenceInput BuildEvidence(
        IntegratedRiskEvidence source,
        string reference)
    {
        return new AiEvidenceInput
        {
            EvidenceReference = reference,

            Kind = source.Kind,
            Source = source.Source,
            Status = source.Status,

            IsRequired = source.IsRequired,

            IsHistoricalEvidence =
                source.IsHistoricalEvidence,

            IsEstimatedPath = source.IsEstimatedPath,

            PackageIdentityLinked =
                source.PackageIdentityLinked,

            ActionIdentityLinked =
                source.ActionIdentityLinked,

            TargetIdentityLinked =
                source.TargetIdentityLinked,

            ConditionSatisfied =
                source.ConditionSatisfied,

            HasConflict = source.HasConflict
        };
    }

    // 임의 문자열 대신 정상적인 분석 식별자만 허용
    private static string NormalizeAnalysisId(string value)
    {
        return Guid.TryParse(value, out Guid id)
            ? id.ToString("N")
            : "Unavailable";
    }

    // 버전 형식 이외의 문자열은 전달하지 않음
    private static string NormalizeVersion(string value)
    {
        return value is not null &&
               value.Length <= 32 &&
               Version.TryParse(value, out Version? version)
            ? version.ToString()
            : "Unavailable";
    }

    // 기존 통합 판정 규칙의 식별자 형식만 허용
    private static string NormalizeRuleId(string value)
    {
        if (string.IsNullOrEmpty(value))
            return "Unavailable";

        if (value.Length > 16)
            return "Unavailable";

        bool validPrefix =
            value.StartsWith("IR-", StringComparison.Ordinal) ||
            value.StartsWith("IRP-", StringComparison.Ordinal);

        if (!validPrefix)
            return "Unavailable";

        int separator = value.IndexOf('-');

        string suffix = value[(separator + 1)..];

        return suffix.Length == 3 &&
               suffix.All(c => c >= '0' && c <= '9')
            ? value
            : "Unavailable";
    }

    // 로컬 LLM 요청에 사용할 JSON 생성
    public static string ToJson(AiAnalysisInput input)
    {
        ArgumentNullException.ThrowIfNull(input);

        return JsonSerializer.Serialize(input, JsonOptions);
    }
}
