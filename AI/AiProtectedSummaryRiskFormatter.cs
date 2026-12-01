namespace MSIRiskAnalyzer;

// 원본 분석의 핵심 사실과 LLM 보조 설명을 분리
public static class AiProtectedSummaryRiskFormatter
{
    public const string FormatterVersion = "1.3.0";

    // 검증 여부를 원본 데이터 기준으로 표시
    private static string VerificationText(bool value)
    {
        return value ? "검증됨" : "미검증";
    }

    // 분석 요약의 핵심 사실 보호
    public static string BuildSummary(
        AiAnalysisInput input,
        string aiSummary)
    {
        ArgumentNullException.ThrowIfNull(input);

        var lines = new List<string>();

        lines.Add("[규칙 기반 핵심 사실]");

        lines.Add(
            $"원본 분석 상태: {input.AnalysisStatus}. " +
            $"통합 위험 판정: {input.Risk}. " +
            $"증거 수준: {input.EvidenceLevel}.");

        lines.Add(
            $"원본 입력 CustomAction: {input.InputActionCount}개, " +
            $"원본 분석 결과 CustomAction: {input.AnalyzedActionCount}개.");

        lines.Add(
            $"AI 입력 CustomAction: {input.IncludedActionCount}개, " +
            $"AI 입력 증거: {input.IncludedEvidenceCount}개.");

        lines.Add(
            $"비인가 권한상승: " +
            $"{VerificationText(input.UnauthorizedPrivilegeEscalationVerified)}. " +
            $"실행 세션 연관성: " +
            $"{VerificationText(input.ExecutionSessionVerified)}.");

        // 원본 분석 범위와 AI 입력 범위를 구분
        if (!input.AllActionsAnalyzed)
        {
            lines.Add(
                "원본 분석에서 전체 CustomAction 분석 완료 상태가 " +
                "확인되지 않았습니다.");
        }

        if (input.SelectionLimitReached)
        {
            lines.Add(
                "AI 보조 설명은 선별된 입력 범위를 기준으로 작성됩니다.");
        }

        // LLM 설명은 검증된 핵심 사실과 분리
        lines.Add("");
        lines.Add("[LLM 보조 설명 - 의미 정확성 미검증]");
        lines.Add(AiOutputSafetyFilter.Protect(AiDataConsistencyValidator.Protect(input, aiSummary)));

        return string.Join(Environment.NewLine, lines);
    }

    // 위험 판정의 핵심 근거 보호
    public static string BuildRiskExplanation(
        AiAnalysisInput input,
        string aiExplanation)
    {
        ArgumentNullException.ThrowIfNull(input);

        var lines = new List<string>();

        lines.Add("[규칙 기반 판정 정보]");

        lines.Add(
            $"통합 위험 판정: {input.Risk}. " +
            $"적용 규칙: {input.AppliedRuleId}. " +
            $"증거 수준: {input.EvidenceLevel}.");

        lines.Add(
            $"위험 근거 지원: {input.SupportedRiskCount}개, " +
            $"잠재 위험: {input.PotentialRiskCount}개, " +
            $"추가 검토 필요: {input.ReviewRequiredCount}개, " +
            $"증거 부족: {input.InsufficientEvidenceCount}개.");

        // AI 입력에 포함된 CustomAction만 설명
        foreach (var action in input.Actions)
        {
            lines.Add("");

            lines.Add(
                $"CustomAction {action.ActionReference}: " +
                $"위험 판정 {action.Risk}, " +
                $"적용 규칙 {action.AppliedRuleId}, " +
                $"실행 상태 {action.ExecutionStatus}.");

            lines.Add(
                action.IsElevatedCandidate
                    ? "고권한 실행 후보로 분류되었습니다. " +
                      "후보 분류만으로 실제 실행 여부를 확정하지 않습니다."
                    : "고권한 실행 후보로 분류되지 않았습니다. " +
                      "이 사실만으로 안전성을 확정하지 않습니다.");

            lines.Add(
                $"필수 증거: {action.RequiredEvidenceCount}개, " +
                $"미충족 필수 증거: " +
                $"{action.UnsatisfiedRequiredEvidenceCount}개, " +
                $"접근 제한 증거: " +
                $"{action.AccessRestrictedEvidenceCount}개, " +
                $"충돌 증거: {action.ConflictingEvidenceCount}개.");

            lines.Add(
                $"정적 실행 모드 유효 여부: " +
                $"{action.IsExecutionModeValid}. " +
                "정적 실행 속성은 실제 실행 관측 결과와 구분합니다.");

            if (action.UnsatisfiedRequiredEvidenceCount > 0)
            {
                lines.Add(
                    "필수 증거 조건이 충족되지 않은 상태입니다. " +
                    "구체적인 미충족 원인은 원본 분석 결과에서 " +
                    "확인해야 합니다.");
            }

            if (action.AccessRestrictedEvidenceCount == 0)
            {
                lines.Add(
                    "원본 Action 집계에서 접근 제한 증거는 " +
                    "0개입니다. 증거 부족과 접근 제한은 " +
                    "서로 다른 상태입니다.");
            }

            if (action.AccessRestrictedEvidenceCount > 0)
            {
                lines.Add(
                    "접근 제한 상태만으로 쓰기 권한 허용 여부나 " +
                    "실행 기록의 존재 여부를 확정하지 않습니다.");
            }

            if (action.ConflictingEvidenceCount > 0)
            {
                lines.Add(
                    "증거 간 충돌에 대한 추가 검토가 필요합니다.");
            }
        }

        if (input.OmittedActionCount > 0)
        {
            lines.Add(
                $"AI 입력에서 제외된 CustomAction " +
                $"{input.OmittedActionCount}개의 상세 근거는 " +
                "이 설명에 포함되지 않습니다.");
        }

        lines.Add("");

        lines.Add(
            $"비인가 권한상승: " +
            $"{VerificationText(input.UnauthorizedPrivilegeEscalationVerified)}. " +
            $"실행 세션 연관성: " +
            $"{VerificationText(input.ExecutionSessionVerified)}. " +
            $"증거 진위: " +
            $"{VerificationText(input.EvidenceAuthenticityVerified)}.");

        lines.Add(
            "미검증 상태는 해당 사실의 부재를 의미하지 않습니다.");

        lines.Add(
            "정적 분석 결과만으로 실제 권한상승 성공 여부를 " +
            "확정할 수 없습니다. 실제 검증에는 관련 실행 및 " +
            "권한 관측 증거가 필요합니다.");

        // LLM의 자연어 해석은 별도 영역에 표시
        lines.Add("");
        lines.Add("[LLM 보조 해석 - 의미 정확성 미검증]");
        lines.Add(AiOutputSafetyFilter.Protect(AiDataConsistencyValidator.Protect(input, aiExplanation)));

        return string.Join(Environment.NewLine, lines);
    }
}
