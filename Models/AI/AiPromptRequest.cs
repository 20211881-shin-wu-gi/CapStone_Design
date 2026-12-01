namespace MSIRiskAnalyzer;

// 로컬 LLM에 전달할 프롬프트 요청 정보
public sealed class AiPromptRequest
{
    public string PromptVersion { get; init; } = "1.2.0";

    // 실제 AI 요청에 사용한 구조화 데이터를 검증에 재사용
    internal AiAnalysisInput? FactValidationInput { get; init; }

    public string AnalysisId { get; init; } = "";

    public string SystemPrompt { get; init; } = "";

    public string UserPrompt { get; init; } = "";

    public int InputJsonBytes { get; init; }

    public int IncludedActionCount { get; init; }

    public int IncludedEvidenceCount { get; init; }

    public bool InputTruncated { get; init; }

    public string SelectionPolicyVersion { get; init; } = "";

    public int OmittedActionCount { get; init; }

    public int OmittedEvidenceCount { get; init; }

    public bool SelectionLimitReached { get; init; }

    // 실제 LLM 입력과 응답 검증에서 동일한 참조 사용
    public IReadOnlyList<string> EvidenceReferences
        { get; init; } = Array.Empty<string>();
}
