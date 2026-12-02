namespace MSIRiskAnalyzer;

public sealed class AiAnalysisServiceResult
{
    public string ServiceVersion { get; init; } =
        AiAnalysisService.ServiceVersion;

    // 실행 환경 및 검증 정보의 확보 여부
    public string OutputSafetyFilterVersion { get; init; } = "";
    public bool InputMetadataAvailable { get; init; }
    public bool TimingMetadataAvailable { get; init; }

    public AiAnalysisServiceStatus Status { get; init; }

    // 기존 분석 결과와의 연결을 위한 식별자
    public string AnalysisId { get; init; } = "";

    public string Model { get; init; } = "";

    public string PromptVersion { get; init; } = "";

    public string SelectionPolicyVersion { get; init; } = "";

    // AI 입력 범위
    public int InputJsonBytes { get; init; }

    public int IncludedActionCount { get; init; }

    public int IncludedEvidenceCount { get; init; }

    public int OmittedActionCount { get; init; }

    public int OmittedEvidenceCount { get; init; }

    public bool InputTruncated { get; init; }

    public bool SelectionLimitReached { get; init; }

    public IReadOnlyList<string> EvidenceReferences
        { get; init; } = Array.Empty<string>();

    // AI 실행 및 성능 정보
    public bool GenerationAttempted { get; init; }

    public bool GenerationSucceeded { get; init; }

    public double ElapsedSeconds { get; init; }

    public double GenerationElapsedSeconds { get; init; }

    public int PromptTokenCount { get; init; }

    public int OutputTokenCount { get; init; }

    public double TokensPerSecond { get; init; }

    // 응답 구조 검증 정보
    public bool ResponseValidationAttempted { get; init; }

    public bool ResponseStructureValidated { get; init; }

    // 제한적 사실 일치 검사 통과 여부
    public bool FactConsistencyVerified { get; init; }

    public int ExpectedEvidenceCount { get; init; }

    public int ValidatedEvidenceCount { get; init; }

    // 실패 원인을 구분하기 위한 제한된 오류 정보
    public string ErrorCode { get; init; } = "";

    public string ErrorMessage { get; init; } = "";

    // 모든 구조 검증을 통과한 경우에만 설명 반환
    public AiReportContent? Content { get; init; }

    public bool Success =>
        Status == AiAnalysisServiceStatus.Completed &&
        GenerationSucceeded &&
        ResponseStructureValidated &&
        FactConsistencyVerified &&
        Content is not null;

    // 구조 검증과 의미 정확성 검증을 구분
    // AI 설명의 기본적인 품질 검사 결과
    public bool SemanticQualityCheckAttempted { get; init; }

    public bool SemanticQualityPassed { get; init; }

    public IReadOnlyList<string> SemanticQualityWarnings
        { get; init; } = Array.Empty<string>();
    public bool SemanticAccuracyVerified => false;

    // AI 서비스는 기존 위험 판정을 변경하지 않음
    public bool RiskVerdictChanged => false;

    // AI 설명은 독립적인 보조 정보로만 사용
    public bool IsAdvisoryOnly => true;

    // 취소 요청 이전에 확보된 실행 정보는 보존
    // 취소된 AI 설명은 보고서에 사용하지 않음
    public AiAnalysisServiceResult AsCancelled()
    {
        return new AiAnalysisServiceResult
        {
            ServiceVersion = ServiceVersion,
            OutputSafetyFilterVersion = OutputSafetyFilterVersion,

            Status = AiAnalysisServiceStatus.Cancelled,

            AnalysisId = AnalysisId,
            Model = Model,
            PromptVersion = PromptVersion,
            SelectionPolicyVersion = SelectionPolicyVersion,

            InputMetadataAvailable = InputMetadataAvailable,
            TimingMetadataAvailable = TimingMetadataAvailable,

            InputJsonBytes = InputJsonBytes,
            IncludedActionCount = IncludedActionCount,
            IncludedEvidenceCount = IncludedEvidenceCount,
            OmittedActionCount = OmittedActionCount,
            OmittedEvidenceCount = OmittedEvidenceCount,
            InputTruncated = InputTruncated,
            SelectionLimitReached = SelectionLimitReached,
            EvidenceReferences = EvidenceReferences,

            GenerationAttempted = GenerationAttempted,
            GenerationSucceeded = GenerationSucceeded,
            ElapsedSeconds = ElapsedSeconds,
            GenerationElapsedSeconds = GenerationElapsedSeconds,
            PromptTokenCount = PromptTokenCount,
            OutputTokenCount = OutputTokenCount,
            TokensPerSecond = TokensPerSecond,

            ResponseValidationAttempted =
                ResponseValidationAttempted,

            ResponseStructureValidated =
                ResponseStructureValidated,

            // 취소된 분석은 사실 일치 검증 완료로 처리하지 않음
            FactConsistencyVerified = false,

            ExpectedEvidenceCount = ExpectedEvidenceCount,
            ValidatedEvidenceCount = ValidatedEvidenceCount,

            ErrorCode = "Cancelled",
            ErrorMessage = "사용자가 AI 분석을 취소했습니다.",

            Content = null
        };
    }
}

