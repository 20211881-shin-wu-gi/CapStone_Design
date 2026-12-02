using System.Diagnostics;

namespace MSIRiskAnalyzer;

// 기존 분석 결과를 변경하지 않는 AI 보조 분석 서비스
public sealed class AiAnalysisService
{
    public const string ServiceVersion = "1.15.0";

    private readonly OllamaClientOptions _options;

    public AiAnalysisService(
        OllamaClientOptions? options = null)
    {
        _options = options ?? new OllamaClientOptions();
    }

    public async Task<AiAnalysisServiceResult> AnalyzeAsync(
        AiAnalysisInput? source,
        CancellationToken cancellationToken = default)
    {
        var stopwatch = Stopwatch.StartNew();

        AiPromptRequest? prompt = null;

        OllamaChatResult? response = null;

        AiResponseValidationResult? validation = null;

        // 보호 처리와 사실 일치 검사를 통과한 보고서
        AiReportContent? protectedContent = null;

        bool generationAttempted = false;

        bool validationAttempted = false;

        // 제한적 사실 일치 검사 통과 여부
        bool factConsistencyValidated = false;
        bool semanticQualityCheckAttempted = false;
        IReadOnlyList<string> semanticQualityWarnings =
            Array.Empty<string>();

        // 원본 응답이나 프롬프트를 외부 결과에 포함하지 않음
        AiAnalysisServiceResult CreateResult(
            AiAnalysisServiceStatus status,
            string errorCode = "",
            string errorMessage = "")
        {
            bool completed =
                status == AiAnalysisServiceStatus.Completed &&
                response?.Success == true &&
                validation?.IsValid == true &&
                validation.Content is not null && protectedContent is not null;

            return new AiAnalysisServiceResult
            {
                ServiceVersion = ServiceVersion,

                OutputSafetyFilterVersion =
                    AiOutputSafetyFilter.FilterVersion,

                InputMetadataAvailable = prompt is not null,

                TimingMetadataAvailable = true,

                Status = status,

                AnalysisId = prompt?.AnalysisId ??
                    source?.AnalysisId ?? "",

                // 기존 클라이언트에서 허용하는 모델만 표시
                Model = string.Equals(
                    _options.Model,
                    "qwen3:4b",
                    StringComparison.Ordinal)
                    ? "qwen3:4b"
                    : "",

                PromptVersion =
                    prompt?.PromptVersion ??
                    AiPromptBuilder.PromptVersion,

                SelectionPolicyVersion =
                    prompt?.SelectionPolicyVersion ??
                    AiInputSelectionPolicy.PolicyVersion,

                InputJsonBytes =
                    prompt?.InputJsonBytes ?? 0,

                IncludedActionCount =
                    prompt?.IncludedActionCount ?? 0,

                IncludedEvidenceCount =
                    prompt?.IncludedEvidenceCount ?? 0,

                OmittedActionCount =
                    prompt?.OmittedActionCount ?? 0,

                OmittedEvidenceCount =
                    prompt?.OmittedEvidenceCount ?? 0,

                InputTruncated =
                    prompt?.InputTruncated ?? false,

                SelectionLimitReached =
                    prompt?.SelectionLimitReached ?? false,

                EvidenceReferences = Array.AsReadOnly(
                    prompt?.EvidenceReferences.ToArray() ??
                    Array.Empty<string>()),

                GenerationAttempted =
                    generationAttempted,

                GenerationSucceeded =
                    response?.Success == true,

                ElapsedSeconds =
                    Math.Round(
                        stopwatch.Elapsed.TotalSeconds, 2),

                GenerationElapsedSeconds =
                    response?.ElapsedSeconds ?? 0,

                PromptTokenCount =
                    response?.PromptTokenCount ?? 0,

                OutputTokenCount =
                    response?.OutputTokenCount ?? 0,

                TokensPerSecond =
                    response?.TokensPerSecond ?? 0,

                ResponseValidationAttempted =
                    validationAttempted,

                ResponseStructureValidated =
                    validation?.IsValid == true,

                FactConsistencyVerified =
                    factConsistencyValidated,

                // 의미 품질 검사 결과를 별도로 기록
                SemanticQualityCheckAttempted =
                    semanticQualityCheckAttempted,

                SemanticQualityPassed =
                    semanticQualityCheckAttempted &&
                    semanticQualityWarnings.Count == 0,

                SemanticQualityWarnings =
                    Array.AsReadOnly(
                        semanticQualityWarnings.ToArray()),

                ExpectedEvidenceCount =
                    prompt?.EvidenceReferences.Count ?? 0,

                ValidatedEvidenceCount =
                    validation?.ValidatedEvidenceCount ?? 0,

                ErrorCode = errorCode,

                ErrorMessage = errorMessage,

                // 실패 또는 취소 시 AI 설명을 반환하지 않음
                Content = completed
                    ? protectedContent
                    : null
            };
        }

        AiAnalysisServiceResult Cancelled()
        {
            return CreateResult(
                AiAnalysisServiceStatus.Cancelled,
                "Cancelled",
                "사용자가 AI 보조 분석을 취소했습니다.");
        }

        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            // 분석 결과가 없는 상태에서 AI 호출 금지
            if (source is null)
            {
                return CreateResult(
                    AiAnalysisServiceStatus.InvalidInput,
                    "MissingAnalysisResult",
                    "기존 규칙 기반 분석 결과가 없습니다.");
            }

            // 기존 분석 결과에서 안전한 프롬프트 생성
            try
            {
                prompt = AiPromptBuilder.Build(source);
            }
            catch (InvalidOperationException)
            {
                return CreateResult(
                    AiAnalysisServiceStatus.PromptBuildFailed,
                    "PromptBuildFailed",
                    "AI 입력 제한 또는 보호 정책에 의해 요청이 차단되었습니다.");
            }
            catch (ArgumentException)
            {
                return CreateResult(
                    AiAnalysisServiceStatus.PromptBuildFailed,
                    "InvalidPromptInput",
                    "AI 입력 데이터를 구성할 수 없습니다.");
            }

            cancellationToken.ThrowIfCancellationRequested();

            // 요청마다 독립적인 로컬 API 클라이언트 사용
            using var client = new OllamaClient(_options);

            generationAttempted = true;

            response = await client.GenerateAsync(
                prompt.SystemPrompt,
                prompt.UserPrompt,
                prompt.EvidenceReferences,
                cancellationToken
            ).ConfigureAwait(false);

            cancellationToken.ThrowIfCancellationRequested();

            // API 호출 실패와 응답 검증 실패를 구분
            if (!response.Success)
            {
                var status = response.ErrorCode switch
                {
                    "Cancelled" =>
                        AiAnalysisServiceStatus.Cancelled,

                    "Timeout" =>
                        AiAnalysisServiceStatus.Timeout,

                    "ConnectionFailed" =>
                        AiAnalysisServiceStatus.ConnectionFailed,

                    "InvalidInput" or "RequestTooLarge" =>
                        AiAnalysisServiceStatus.InvalidInput,

                    _ =>
                        AiAnalysisServiceStatus.GenerationFailed
                };

                return CreateResult(
                    status,
                    response.ErrorCode,
                    response.ErrorMessage);
            }

            // 실제 요청에 포함된 동일한 증거 참조 목록 사용
            validationAttempted = true;

            validation = AiResponseValidator.Validate(
                response,
                prompt.EvidenceReferences);

            cancellationToken.ThrowIfCancellationRequested();

            if (!validation.IsValid ||
                validation.Content is null)
            {
                return CreateResult(
                    AiAnalysisServiceStatus.ResponseValidationFailed,
                    validation.ErrorCode,
                    validation.ErrorMessage);
            }

            // 실제 요청에 사용된 구조화 입력을 검증 기준으로 사용
            if (prompt.FactValidationInput is null)
            {
                return CreateResult(
                    AiAnalysisServiceStatus.ResponseValidationFailed,
                    "MissingFactValidationInput",
                    "사실 일치 검사에 필요한 입력이 없습니다.");
            }

            // 구조 검증을 통과한 증거 설명을 규칙 기반으로 보호
            try
            {
                protectedContent =
                    AiProtectedEvidenceFormatter.Apply(
                        prompt.FactValidationInput,
                        validation.Content);
            }
            catch (InvalidOperationException)
            {
                return CreateResult(
                    AiAnalysisServiceStatus.ResponseValidationFailed,
                    "ProtectedEvidenceFormattingFailed",
                    "규칙 기반 증거 설명 보호 처리에 실패했습니다.");
            }

            cancellationToken.ThrowIfCancellationRequested();

            // 최종 보고서에 포함될 내용을 기존 검증기로 검사
            string? factError =
                AiFactConsistencyValidator.Validate(
                    prompt.FactValidationInput,
                    protectedContent,
                    prompt.AnalysisId);

            cancellationToken.ThrowIfCancellationRequested();

            // 알려진 사실 불일치가 발견되면 AI 설명 전체를 차단
            if (factError is not null)
            {
                return CreateResult(
                    AiAnalysisServiceStatus.ResponseValidationFailed,
                    factError,
                    "AI 설명에서 증거와 일치하지 않는 표현이 발견되었습니다.");
            }

            // 제한적 사실 일치 검사 통과 여부를 결과에 기록
            factConsistencyValidated = true;
            // 기존 사실 검증 통과 후 독립적인 품질 검사 수행
            semanticQualityCheckAttempted = true;

            try
            {
                semanticQualityWarnings =
                    AiSemanticQualityValidator.Validate(
                        protectedContent);
            }
            catch (Exception ex) when (
                ex is not OutOfMemoryException &&
                ex is not AccessViolationException)
            {
                semanticQualityWarnings =
                    Array.AsReadOnly(new[]
                    {
                        "SemanticQualityCheckExecutionFailed"
                    });
            }

            // 구조 검증과 제한적 사실 일치 검사 통과
            return CreateResult(
                AiAnalysisServiceStatus.Completed);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            return Cancelled();
        }
        catch (OperationCanceledException)
        {
            return CreateResult(
                AiAnalysisServiceStatus.Timeout,
                "Timeout",
                "AI 분석 제한 시간을 초과했습니다.");
        }
        catch (ArgumentException)
        {
            return CreateResult(
                AiAnalysisServiceStatus.InvalidInput,
                "InvalidConfiguration",
                "AI 실행 설정 또는 입력이 올바르지 않습니다.");
        }
        catch (Exception exception)
            when (exception is not OutOfMemoryException &&
                  exception is not AccessViolationException)
        {
            // 예외 원문이나 스택 추적의 외부 노출 방지
            return CreateResult(
                AiAnalysisServiceStatus.UnexpectedError,
                "UnexpectedError",
                "AI 보조 분석 중 처리할 수 없는 오류가 발생했습니다.");
        }
        finally
        {
            stopwatch.Stop();
        }
    }
}


