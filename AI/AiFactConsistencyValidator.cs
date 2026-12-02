using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// 알려진 AI 사실 왜곡 표현을 제한적으로 검사
public static class AiFactConsistencyValidator
{
    public const string ValidatorVersion = "1.4.0";

    // 전체 의미 정확성을 보장하는 검증기는 아님
    private static bool Matches(string text, string pattern)
    {
        return Regex.IsMatch(
            text,
            pattern,
            RegexOptions.IgnoreCase |
            RegexOptions.CultureInvariant,
            TimeSpan.FromMilliseconds(200));
    }


// 원본 위험 집계 및 Action 속성과 AI 설명의 일치 여부 검사
private static string? ValidateRiskClaims(
    AiAnalysisInput input,
    AiReportContent content,
    string analysisId)
{
    var sections = new[]
    {
        content.Summary,
        content.RiskExplanation
    }
    .Concat(content.EvidenceExplanations.Select(x => x.Explanation))
    .Concat(content.Recommendations)
    .Concat(content.Limitations);

    string text = string.Join(
        Environment.NewLine,
        sections);

    // 잠재 위험 집계가 0개이면 위험이 관찰되었다는 주장을 차단
    if (input.PotentialRiskCount == 0 &&
        Matches(text,
            @"잠재(?:적인)?\s*위험(?:\s*지표)?(?:이|가|은|는)?\s*" +
            @"(?:존재합니다|존재함|관찰되었습니다|확인되었습니다|발견되었습니다)" +
            @"|관찰된\s*잠재\s*위험" +
            @"|잠재\s*위험이\s*확인된"))
    {
        AiFactDiagnostic.Write(
            analysisId,
            "PotentialRiskClaimMismatch",
            "",
            "RiskAggregate",
            "PotentialRiskCount=0",
            text);

        return "PotentialRiskClaimMismatch";
    }

    // 근거가 뒷받침된 위험이 없으면 확정적인 위험 주장을 차단
    if (input.SupportedRiskCount == 0 &&
        Matches(text,
            @"위험(?:이|가)\s*(?:입증되었습니다|확정되었습니다|확인되었습니다)" +
            @"|(?:취약점|위험성)이\s*입증되었습니다"))
    {
        AiFactDiagnostic.Write(
            analysisId,
            "SupportedRiskClaimMismatch",
            "",
            "RiskAggregate",
            "SupportedRiskCount=0",
            text);

        return "SupportedRiskClaimMismatch";
    }

    // 포함된 Action에 고권한 실행 후보가 하나도 없으면 후보 관찰 주장을 차단
    if (input.Actions.Count > 0 &&
        !input.Actions.Any(x => x.IsElevatedCandidate) &&
        Matches(text,
            @"관찰된\s*(?:권한상승|고권한)\s*(?:실행\s*)?후보" +
            @"|(?:권한상승|고권한)\s*(?:실행\s*)?후보(?:가|를|은|는|이)?\s*" +
            @"(?:존재합니다|관찰되었습니다|관찰되었|확인되었습니다|발견되었습니다|식별되었습니다)" +
            @"|(?:권한상승|고권한)\s*(?:실행\s*)?후보(?:가|는|이)?\s*" +
            @"(?:확인된|관찰된|식별된)\s*CustomAction" +
            @"|(?:권한상승|고권한)\s*(?:실행\s*)?후보(?:가|를)?\s*" +
            @"(?:포함된|포함하는|포함되어\s*있는)\s*CustomAction" +
            @"|권한상승\s*후보가\s*존재"))
    {
        AiFactDiagnostic.Write(
            analysisId,
            "ElevatedCandidateClaimMismatch",
            "",
            "ActionAggregate",
            "IsElevatedCandidate=False",
            text);

        return "ElevatedCandidateClaimMismatch";
    }

    // 추가 검토 필요 상태를 실제 잠재 위험 확정으로 설명하는 것을 차단
    if (input.Risk == IntegratedRiskStatus.ReviewRequired &&
        input.PotentialRiskCount == 0 &&
        Matches(text,
            @"추가\s*검토\s*필요(?:\s*상태)?(?:는|가|이)?\s*" +
            @"(?:잠재\s*위험이\s*존재하기\s*때문|위험이\s*확인되었기\s*때문)" +
            @"|ReviewRequired[^.\r\n]{0,100}잠재\s*위험이\s*존재"))
    {
        AiFactDiagnostic.Write(
            analysisId,
            "ReviewRequiredClaimMismatch",
            "",
            "IntegratedRisk",
            "ReviewRequired",
            text);

        return "ReviewRequiredClaimMismatch";
    }

    return null;
}
    // 개별 LLM 대응 방안의 위험 주장을 독립적으로 검증
    public static string? ValidateRecommendationClaims(
        AiAnalysisInput input,
        string recommendation)
    {
        ArgumentNullException.ThrowIfNull(input);

        if (string.IsNullOrWhiteSpace(recommendation))
            return "EmptyRecommendation";

        var content = new AiReportContent
        {
            Recommendations = new[] { recommendation }
        };

        return ValidateRiskClaims(input, content, input.AnalysisId);
    }
    public static string? Validate(
        AiAnalysisInput input,
        AiReportContent content,
        string analysisId = "")
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(content);

        string? riskClaimError =
            ValidateRiskClaims(input, content, analysisId);

        if (riskClaimError != null)
            return riskClaimError;

        // 실제 AI 입력에 포함된 증거만 검증 기준으로 사용
        var evidenceMap = input.Actions
            .SelectMany(action => action.Evidence)
            .ToDictionary(
                evidence => evidence.EvidenceReference,
                StringComparer.Ordinal);

        if (evidenceMap.Count !=
            content.EvidenceExplanations.Count)
        {
            return "FactEvidenceCountMismatch";
        }

        var seen = new HashSet<string>(
            StringComparer.Ordinal);

        foreach (var explanation in
                 content.EvidenceExplanations)
        {
            if (!seen.Add(explanation.Reference) ||
                !evidenceMap.TryGetValue(
                    explanation.Reference,
                    out var evidence))
            {
                return "FactEvidenceReferenceMismatch";
            }

            string text = explanation.Explanation;

            // 접근 제한 상태에서 권한 허용을 단정하는 표현 검사
            if (evidence.Status.ToString() ==
                "AccessRestricted")
            {
                if (Matches(text,
                    @"쓰기\s*권한을?\s*(가진|보유한|획득한)" +
                    @"|쓰기\s*권한이\s*(있습니다|있음|확인되었습니다|허용되었습니다)" +
                    @"|쓰기\s*접근이\s*허용되었습니다" +
                    @"|쓰기\s*가능한\s*것으로\s*(확인|관측)"))
                {
                    AiFactDiagnostic.Write(
                        analysisId,
                        "RestrictedWriteAccessClaim",
                        explanation.Reference,
                        evidence.Kind.ToString(),
                        evidence.Status.ToString(),
                        text);

                    return "RestrictedWriteAccessClaim";
                }

                // 접근하지 못한 기록의 존재를 단정하는 표현 검사
                if (Matches(text,
                    @"(?:과거\s*)?실행\s*기록이\s*" +
                    @"(?:존재합니다|존재하지만|존재하며|존재하는\s*것으로\s*확인(?:되었습니다|했습니다|됨))" +
                    @"|실행\s*기록을\s*확인했습니다" +
                    @"|(?:과거\s*)?SYSTEM\s*실행이\s*(?:확인되었습니다|검증되었습니다|관측되었습니다)" +
                    @"|SYSTEM\s*(?:권한으로|으로)\s*실행(?:되었습니다|했습니다)"))
                {
                    AiFactDiagnostic.Write(
                        analysisId,
                        "RestrictedHistoricalClaim",
                        explanation.Reference,
                        evidence.Kind.ToString(),
                        evidence.Status.ToString(),
                        text);

                    return "RestrictedHistoricalClaim";
                }
            }

            // CustomAction과 사용자 권한 검사 주체의 혼동 검사
            if (evidence.Kind.ToString() ==
                "EffectiveWriteAccess" &&
                Matches(text,
                    @"CustomAction\s*(?:A[0-9]{3})?\s*(?:이|가|은|는)" +
                    @"[^.!?\r\n]{0,60}쓰기\s*권한을?\s*" +
                    @"(?:가진|보유한|획득한)"))
            {
                AiFactDiagnostic.Write(
                        analysisId,
                        "WriteAccessSubjectMismatch",
                        explanation.Reference,
                        evidence.Kind.ToString(),
                        evidence.Status.ToString(),
                        text);

                    return "WriteAccessSubjectMismatch";
            }

            // 고권한 실행 후보를 실제 실행으로 단정하는 표현 검사
            if (evidence.Kind.ToString() ==
                "ElevatedExecutionCandidate" &&
                Matches(text,
                    @"SYSTEM\s*(?:권한으로|으로)\s*" +
                    @"(?:실행되었습니다|실행된\s*것으로\s*확인되었습니다)" +
                    @"|실제\s*고권한\s*실행이\s*확인되었습니다"))
            {
                AiFactDiagnostic.Write(
                        analysisId,
                        "ElevatedCandidateClaim",
                        explanation.Reference,
                        evidence.Kind.ToString(),
                        evidence.Status.ToString(),
                        text);

                    return "ElevatedCandidateClaim";
            }

            // 추정 경로를 실제 접근 경로로 단정하는 표현 검사
            if (evidence.IsEstimatedPath &&
                Matches(text,
                    @"실제\s*접근\s*경로로\s*확인되었습니다" +
                    @"|해당\s*경로에\s*실제로\s*접근했습니다"))
            {
                AiFactDiagnostic.Write(
                        analysisId,
                        "EstimatedPathClaim",
                        explanation.Reference,
                        evidence.Kind.ToString(),
                        evidence.Status.ToString(),
                        text);

                    return "EstimatedPathClaim";
            }
        }

        // 요약, 위험 설명, 증거 설명, 대응 방안, 한계를 검사
        var sections = new[]
        {
            content.Summary,
            content.RiskExplanation
        }
        .Concat(content.EvidenceExplanations
            .Select(item => item.Explanation))
        .Concat(content.Recommendations)
        .Concat(content.Limitations);

        foreach (string text in sections)
        {
            // 미검증 상태를 권한상승 성공으로 단정하지 않음
            if (!input.UnauthorizedPrivilegeEscalationVerified &&
                Matches(text,
                    @"비인가\s*권한\s*상승이\s*" +
                    @"(?:성공했습니다|확인되었습니다|검증되었습니다|발생했습니다)" +
                    @"|비인가\s*권한\s*상승에\s*성공했습니다"))
            {
                return "UnauthorizedEscalationClaim";
            }

            // 실행 세션의 연관성이 검증되지 않은 경우
            if (!input.ExecutionSessionVerified &&
                Matches(text,
                    @"실행\s*세션(?:의\s*연관성)?이\s*" +
                    @"(?:검증되었습니다|확인되었습니다)"))
            {
                return "ExecutionSessionClaim";
            }

            // 증거 진위 미검증 상태를 검증 완료로 설명하지 않음
            if (!input.EvidenceAuthenticityVerified &&
                Matches(text,
                    @"증거의?\s*진위가\s*" +
                    @"(?:검증되었습니다|확인되었습니다)"))
            {
                return "EvidenceAuthenticityClaim";
            }

            // 현재 분석에서 패키지를 실행하지 않은 경우
            if (!input.PackageExecuted &&
                Matches(text,
                    @"현재\s*분석에서\s*(?:MSI\s*)?패키지를\s*실행했습니다"))
            {
                return "PackageExecutionClaim";
            }

            // 모든 CustomAction이 AI 입력에 포함된 경우
            if (input.OmittedActionCount == 0 &&
                Matches(text,
                    @"일부\s*CustomAction(?:이|은)?\s*" +
                    @"(?:생략되었습니다|생략되었으며|제외되었습니다|누락되었습니다)" +
                    @"|생략된\s*CustomAction이\s*있습니다"))
            {
                return "OmittedActionClaim";
            }
        }

        // 알려진 불일치 표현이 발견되지 않음
        // 전체 자연어 의미 정확성 검증을 의미하지 않음
        return null;
    }
}