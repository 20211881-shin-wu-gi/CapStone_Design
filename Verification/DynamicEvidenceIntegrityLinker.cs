using System;

namespace MSIRiskAnalyzer;

// 동적 증거 분석 결과와 별도의 파일 무결성 결과 연계
public static class DynamicEvidenceIntegrityLinker
{
    public static void Attach(
        DynamicEvidenceAnalysisResult dynamicResult,
        EvidenceIntegritySessionResult integrityResult)
    {
        ArgumentNullException.ThrowIfNull(dynamicResult);
        ArgumentNullException.ThrowIfNull(integrityResult);

        if (integrityResult.Session is null ||
            integrityResult.SessionId == Guid.Empty ||
            integrityResult.SessionId !=
                integrityResult.Session.SessionId ||
            !integrityResult.AnalysisCompletedUtc.HasValue)
        {
            throw new ArgumentException(
                "완료된 무결성 분석 세션이 필요합니다.",
                nameof(integrityResult));
        }

        // 위험 판정이나 기존 실행 증거를 변경하지 않음
        dynamicResult.FileIntegritySession =
            integrityResult;

        const string limitation =
            "파일 무결성 세션은 별도 수집 결과이며 " +
            "동적 실행 증거와 동일한 시점의 파일 내용 또는 " +
            "동일한 실행 세션을 증명하지 않습니다.";

        if (!dynamicResult.Limitations.Contains(limitation))
        {
            dynamicResult.Limitations.Add(limitation);
        }
    }
}
