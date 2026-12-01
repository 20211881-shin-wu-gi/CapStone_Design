using System.Text;
using System.Text.Json;

namespace MSIRiskAnalyzer;

// 실험 환경에서만 사용하는 제한적 AI 진단 기능
internal static class AiFactDiagnostic
{
    public const string DiagnosticVersion = "1.0.0";

    // 명시적으로 활성화한 경우에만 기록
    public static bool IsEnabled =>
        string.Equals(
            Environment.GetEnvironmentVariable(
                "MSI_ANALYZER_AI_DIAGNOSTICS"),
            "1",
            StringComparison.Ordinal);

    public static void Write(
        string analysisId,
        string errorCode,
        string evidenceReference,
        string evidenceKind,
        string evidenceStatus,
        string explanation)
    {
        if (!IsEnabled)
            return;

        try
        {
            // 사용자별 로컬 저장 공간 사용
            string directory = Path.Combine(
                Environment.GetFolderPath(
                    Environment.SpecialFolder.LocalApplicationData),
                "MSIRiskAnalyzer",
                "Diagnostics");

            Directory.CreateDirectory(directory);

            // 진단 파일에 기록되는 설명의 최대 길이 제한
            string limitedExplanation =
                explanation.Length > 4096
                    ? explanation[..4096]
                    : explanation;

            var record = new
            {
                TimestampUtc = DateTime.UtcNow.ToString("O"),
                DiagnosticVersion,
                ValidatorVersion =
                    AiFactConsistencyValidator.ValidatorVersion,
                PromptVersion = AiPromptBuilder.PromptVersion,
                ServiceVersion = AiAnalysisService.ServiceVersion,
                AnalysisId = analysisId,
                ErrorCode = errorCode,
                EvidenceReference = evidenceReference,
                EvidenceKind = evidenceKind,
                EvidenceStatus = evidenceStatus,
                BlockedExplanation = limitedExplanation,
                ExplanationTruncated = explanation.Length > 4096,
                AdvisoryOutputAllowed = false,
                RiskVerdictChanged = false
            };

            // 제어 문자와 줄바꿈은 JSON 직렬화로 처리
            string json = JsonSerializer.Serialize(
                record,
                new JsonSerializerOptions
                {
                    WriteIndented = true,
                    Encoder =
                        System.Text.Encodings.Web.JavaScriptEncoder
                            .Create(
                                System.Text.Unicode.UnicodeRanges.All)
                });

            // 이전 실험 결과를 덮어쓰지 않도록 고유 파일 생성
            string filename =
                $"AI_FactDiagnostic_{DateTime.UtcNow:yyyyMMdd_HHmmss_fff}_{Guid.NewGuid():N}.json";

            string path = Path.Combine(directory, filename);

            using var stream = new FileStream(
                path,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None);

            using var writer = new StreamWriter(
                stream,
                new UTF8Encoding(false));

            writer.Write(json);
        }
        catch (Exception exception)
            when (exception is not OutOfMemoryException &&
                  exception is not AccessViolationException)
        {
            // 진단 기록 실패가 기존 분석 결과에 영향을 주지 않음
        }
    }
}