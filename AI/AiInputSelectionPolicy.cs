namespace MSIRiskAnalyzer;

// 기존 분석 결과를 변경하지 않는 AI 전용 선별 정책
public static class AiInputSelectionPolicy
{
    public const string PolicyVersion = "1.0.0";

    public const int MaxActions = 4;

    public const int MaxEvidencePerAction = 3;

    public const int MaxTotalEvidence = 6;

    public const int MaxInputJsonBytes = 8192;

    // CustomAction의 보안 검토 우선순위 결정
    internal static int GetActionPriority(
        IntegratedRiskActionResult action)
    {
        if (action.ConflictingEvidenceCount > 0)
            return 0;

        if (action.UnsatisfiedRequiredEvidenceCount > 0)
            return 1;

        if (action.AccessRestrictedEvidenceCount > 0)
            return 2;

        return action.Risk.ToString() switch
        {
            "SupportedRisk" => 3,
            "PotentialRisk" => 4,
            "ReviewRequired" => 5,
            "InsufficientEvidence" => 6,
            _ => action.IsElevatedCandidate ? 7 : 8
        };
    }

    // 증거의 보안 검토 중요도 결정
    internal static int GetEvidencePriority(
        IntegratedRiskEvidence evidence)
    {
        if (evidence.HasConflict)
            return 0;

        if (evidence.IsRequired &&
            !evidence.ConditionSatisfied)
            return 1;

        if (evidence.Status.ToString() == "AccessRestricted")
            return 2;

        if (evidence.IsRequired)
            return 3;

        return 4;
    }

    // 원본 순서를 유지하는 식별자와 우선순위 정보를 사용
    internal static IReadOnlyDictionary<int, int[]> SelectEvidence(
        IReadOnlyList<IntegratedRiskActionResult> actions)
    {
        ArgumentNullException.ThrowIfNull(actions);

        var candidates = actions
            .SelectMany((action, actionIndex) =>
                action.Evidence.Select((evidence, evidenceIndex) =>
                    new
                    {
                        ActionIndex = actionIndex,
                        EvidenceIndex = evidenceIndex,
                        Priority = GetEvidencePriority(evidence)
                    }))
            .OrderBy(x => x.Priority)
            .ThenBy(x => x.ActionIndex)
            .ThenBy(x => x.EvidenceIndex);

        var selected = new Dictionary<int, List<int>>();

        int total = 0;

        foreach (var candidate in candidates)
        {
            if (total >= MaxTotalEvidence)
                break;

            if (!selected.TryGetValue(
                candidate.ActionIndex, out var indices))
            {
                indices = new List<int>();

                selected.Add(
                    candidate.ActionIndex, indices);
            }

            if (indices.Count >= MaxEvidencePerAction)
                continue;

            indices.Add(candidate.EvidenceIndex);

            total++;
        }

        return selected.ToDictionary(
            item => item.Key,
            item => item.Value.OrderBy(x => x).ToArray());
    }
}
