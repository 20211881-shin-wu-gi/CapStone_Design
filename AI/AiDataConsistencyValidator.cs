using System.Globalization;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// 원본 구조화 데이터와 LLM 보조 설명의 명시적 사실 비교
public static class AiDataConsistencyValidator
{
    public const string ValidatorVersion = "1.3.0";

    private static readonly TimeSpan RegexTimeout =
        TimeSpan.FromMilliseconds(200);

    private const RegexOptions Options =
        RegexOptions.IgnoreCase |
        RegexOptions.CultureInvariant;

    // 증거 식별자와 Action 식별자를 구분
    private const string EvidencePattern =
        @"(?<![A-Za-z0-9])A[0-9]{3}-E[0-9]{3}(?![A-Za-z0-9])";

    private const string ActionPattern =
        @"(?<![A-Za-z0-9])A[0-9]{3}(?![A-Za-z0-9]|-E)";

    private static MatchCollection Find(
        string text,
        string pattern)
    {
        return Regex.Matches(
            text,
            pattern,
            Options,
            RegexTimeout);
    }

    // 명확하게 범위가 지정된 수치 표현만 비교
    private static bool CountMismatch(
        string text,
        string label,
        int expected)
    {
        string pattern =
            @"(?:" + label + @")" +
            @"\s*(?:수|개수)?\s*" +
            @"(?:은|는|이|가|:|=)?\s*" +
            @"(?<count>[0-9][0-9,]*)\s*" +
            @"(?:개|건)(?!\s*(?:이상|이하|초과|미만|정도))";

        foreach (Match match in Find(text, pattern))
        {
            string raw = match.Groups["count"]
                .Value.Replace(",", "");

            if (!int.TryParse(
                raw,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out int actual))
            {
                return true;
            }

            if (actual != expected)
                return true;
        }

        return false;
    }

    // 원본 분석 범위와 AI 입력 범위를 구분하여 비교
    private static string? ValidateCounts(
        AiAnalysisInput input,
        string text)
    {
        if (CountMismatch(
            text,
            @"원본\s*입력\s*CustomAction",
            input.InputActionCount))
        {
            return "InputActionCountMismatch";
        }

        if (CountMismatch(
            text,
            @"원본\s*분석(?:\s*결과)?\s*CustomAction",
            input.AnalyzedActionCount))
        {
            return "AnalyzedActionCountMismatch";
        }

        if (CountMismatch(
            text,
            @"AI\s*입력\s*CustomAction(?:\s*포함)?",
            input.IncludedActionCount))
        {
            return "IncludedActionCountMismatch";
        }

        if (CountMismatch(
            text,
            @"AI\s*입력(?:에서)?\s*(?:생략된|제외된)\s*CustomAction",
            input.OmittedActionCount))
        {
            return "OmittedActionCountMismatch";
        }

        if (CountMismatch(
            text,
            @"AI\s*입력\s*증거(?:\s*포함)?",
            input.IncludedEvidenceCount))
        {
            return "IncludedEvidenceCountMismatch";
        }

        if (CountMismatch(
            text,
            @"AI\s*입력(?:에서)?\s*(?:생략된|제외된)\s*증거",
            input.OmittedEvidenceCount))
        {
            return "OmittedEvidenceCountMismatch";
        }

        return null;
    }

    // 실제 AI 입력에 존재하는 식별자만 허용
    private static string? ValidateReferences(
        AiAnalysisInput input,
        string text)
    {
        var actionReferences = input.Actions
            .Select(x => x.ActionReference)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var evidenceReferences = input.Actions
            .SelectMany(x => x.Evidence)
            .Select(x => x.EvidenceReference)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (Match match in Find(text, EvidencePattern))
        {
            if (!evidenceReferences.Contains(match.Value))
                return "UnknownTextEvidenceReference";
        }

        foreach (Match match in Find(text, ActionPattern))
        {
            if (!actionReferences.Contains(match.Value))
                return "UnknownTextActionReference";
        }

        return null;
    }

    // 명시적인 Action별 상태 표현을 원본과 비교
    private static string? ValidateActions(
        AiAnalysisInput input,
        string text)
    {
        foreach (var action in input.Actions)
        {
            string reference =
                Regex.Escape(action.ActionReference);

            string prefix =
                @"(?<![A-Za-z0-9])" +
                reference +
                @"(?![A-Za-z0-9]|-E)\s*[:：]?\s*";

            string candidatePattern =
                prefix +
                @"고권한\s*실행\s*후보\s*" +
                @"(?:여부)?\s*[:=]\s*" +
                @"(?<value>true|false)(?![A-Za-z])";

            foreach (Match match in Find(
                text, candidatePattern))
            {
                bool actual = bool.Parse(
                    match.Groups["value"].Value);

                if (actual != action.IsElevatedCandidate)
                    return "ElevatedCandidateStateMismatch";
            }

            string executionPattern =
                prefix +
                @"실행\s*상태\s*[:=]\s*" +
                @"(?<value>[A-Za-z][A-Za-z0-9_]*)";

            foreach (Match match in Find(
                text, executionPattern))
            {
                if (!string.Equals(
                    match.Groups["value"].Value,
                    action.ExecutionStatus.ToString(),
                    StringComparison.OrdinalIgnoreCase))
                {
                    return "ActionExecutionStateMismatch";
                }
            }

            // Action 식별자가 명시된 증거 수치만 비교
            if (CountMismatch(
                text,
                prefix + @"접근\s*제한\s*증거",
                action.AccessRestrictedEvidenceCount))
            {
                return "RestrictedEvidenceCountMismatch";
            }

            if (CountMismatch(
                text,
                prefix + @"충돌\s*증거",
                action.ConflictingEvidenceCount))
            {
                return "ConflictingEvidenceCountMismatch";
            }

            if (CountMismatch(
                text,
                prefix + @"필수\s*증거",
                action.RequiredEvidenceCount))
            {
                return "RequiredEvidenceCountMismatch";
            }

            if (CountMismatch(
                text,
                prefix + @"미충족\s*필수\s*증거",
                action.UnsatisfiedRequiredEvidenceCount))
            {
                return "UnsatisfiedEvidenceCountMismatch";
            }
        }

        return null;
    }

    // 증거 식별자에 연결된 명시적 상태 표현 비교
    private static string? ValidateEvidenceStates(
        AiAnalysisInput input,
        string text)
    {
        foreach (var evidence in input.Actions
            .SelectMany(x => x.Evidence))
        {
            string reference =
                Regex.Escape(evidence.EvidenceReference);

            string pattern =
                @"(?<![A-Za-z0-9])" +
                reference +
                @"(?![A-Za-z0-9])\s*[:：]?\s*" +
                @"(?:증거\s*)?상태\s*[:=]\s*" +
                @"(?<value>[A-Za-z][A-Za-z0-9_]*)";

            foreach (Match match in Find(text, pattern))
            {
                if (!string.Equals(
                    match.Groups["value"].Value,
                    evidence.Status.ToString(),
                    StringComparison.OrdinalIgnoreCase))
                {
                    return "EvidenceStateMismatch";
                }
            }
        }

        return null;
    }

    // 영어 및 한국어 위험 분류를 원본 상태로 변환
    private static string NormalizeRiskLabel(string value)
    {
        string normalized = Regex.Replace(
            value, @"\s+", "");

        return normalized switch
        {
            "잠재적위험" => "PotentialRisk",
            "지원된위험" => "SupportedRisk",
            "검토필요" => "ReviewRequired",
            "증거부족" => "InsufficientEvidence",
            "위험징후미관측" => "NoRiskIndicatorsObserved",
            _ => value
        };
    }

    // 전체 위험 판정과 Action별 위험 판정 구분
    private static string? ValidateRiskClaims(
        AiAnalysisInput input,
        string text)
    {
        const string riskValues =
            @"SupportedRisk|PotentialRisk|ReviewRequired|" +
            @"InsufficientEvidence|NoRiskIndicatorsObserved|" +
            @"잠재적\s*위험|지원된\s*위험|" +
            @"검토\s*필요|증거\s*부족|위험\s*징후\s*미관측";

        // 다른 문장에 등장하는 식별자의 영향 방지
        foreach (string sentence in Regex.Split(
            text, @"[.!?\r\n;]+"))
        {
            if (string.IsNullOrWhiteSpace(sentence))
                continue;

            string remaining = sentence;

            // Action별 판정을 먼저 검사
            foreach (var action in input.Actions)
            {
                string actionPattern =
                    @"(?<![A-Za-z0-9])" +
                    Regex.Escape(action.ActionReference) +
                    @"(?![A-Za-z0-9]|-E)\s*[:：]?\s*" +
                    @"위험\s*(?:등급|판정|분류)\s*" +
                    @"(?:은|는|이|가|:|=)?\s*['""`]?" +
                    @"(?<risk>" + riskValues +
                    @")(?![A-Za-z])";

                foreach (Match match in Find(
                    remaining, actionPattern))
                {
                    string actual = NormalizeRiskLabel(
                        match.Groups["risk"].Value);

                    if (!string.Equals(
                        actual,
                        action.Risk.ToString(),
                        StringComparison.OrdinalIgnoreCase))
                    {
                        return "ActionRiskVerdictMismatch";
                    }
                }

                // 검사한 Action 판정은 전체 판정 검사에서 제외
                remaining = Regex.Replace(
                    remaining,
                    actionPattern,
                    " ",
                    Options,
                    RegexTimeout);
            }

            // 명시적인 전체 위험 판정 검사
            string overallPattern =
                @"(?:전체\s*|통합\s*|최종\s*)?" +
                @"위험\s*(?:등급|판정|분류)\s*" +
                @"(?:은|는|이|가|:|=)?\s*['""`]?" +
                @"(?<risk>" + riskValues +
                @")(?![A-Za-z])";

            // 한국어 서술형 위험 분류 검사
            string narrativePattern =
                @"(?:현재\s*)?(?:전체\s*|통합\s*)?" +
                @"분석\s*결과(?:는|가|를)?\s*" +
                @"['""`]?(?<risk>" + riskValues + @")" +
                @"['""`]?\s*(?:으?로)\s*" +
                @"(?:분류|판정|평가)";

            foreach (string pattern in new[]
            {
                overallPattern,
                narrativePattern
            })
            {
                foreach (Match match in Find(
                    remaining, pattern))
                {
                    string actual = NormalizeRiskLabel(
                        match.Groups["risk"].Value);

                    if (!string.Equals(
                        actual,
                        input.Risk.ToString(),
                        StringComparison.OrdinalIgnoreCase))
                    {
                        return "RiskVerdictMismatch";
                    }
                }
            }
        }

        return null;
    }

    // 전체 수보다 부분 수가 큰 잘못된 수치 관계 검사
    private static string? ValidateCountRelations(
        AiAnalysisInput input,
        string text)
    {
        string pattern =
            @"(?<total>[0-9][0-9,]*)\s*(?:개|건)" +
            @"(?:의)?\s*(?:필수\s*)?" +
            @"(?:증거(?:\s*조건)?|CustomAction)?\s*" +
            @"(?:중|가운데)\s*" +
            @"(?:생략된\s*|제외된\s*|포함된\s*)?" +
            @"(?<part>[0-9][0-9,]*)\s*(?:개|건)";

        foreach (Match match in Find(text, pattern))
        {
            if (!int.TryParse(
                match.Groups["total"].Value.Replace(",", ""),
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out int total) ||
                !int.TryParse(
                match.Groups["part"].Value.Replace(",", ""),
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out int part))
            {
                return "InvalidCountRelation";
            }

            if (part > total)
                return "ImpossibleCountRelation";
        }

        // 전체 AI 선별 범위는 포함 수와 생략 수의 합
        long totalEvidence =
            (long)input.IncludedEvidenceCount +
            input.OmittedEvidenceCount;

        string totalPattern =
            @"AI\s*(?:입력\s*)?(?:선별\s*)?" +
            @"전체\s*증거\s*(?:수|개수)?\s*" +
            @"(?:은|는|이|가|:|=)?\s*" +
            @"(?<count>[0-9][0-9,]*)\s*(?:개|건)";

        foreach (Match match in Find(text, totalPattern))
        {
            if (!long.TryParse(
                match.Groups["count"].Value.Replace(",", ""),
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out long actual) ||
                actual != totalEvidence)
            {
                return "TotalSelectionEvidenceCountMismatch";
            }
        }

        // 생략된 AI 입력과 실제 미수집 증거는 다른 개념
        string conflationPattern =
            @"(?:생략된|제외된)\s*(?:[0-9,]+\s*개의?\s*)?" +
            @"증거(?:는|가|를|을)?\s*" +
            @"(?:미수집\s*상태|수집되지\s*않았|" +
            @"존재하지\s*않|추가로\s*수집)";

        if (Find(text, conflationPattern).Count > 0)
            return "OmittedEvidenceCollectionConflation";

        return null;
    }

    // 필수 증거 집계와 근거 없는 관측 수치 검사
    private static string? ValidateEvidenceCountClaims(
        AiAnalysisInput input,
        string text)
    {
        // 전체 필수 증거 수의 다양한 표기 지원
        string requiredScope =
            @"(?:" +
            @"(?<total>[0-9][0-9,]*)\s*(?:개|건)(?:의)?\s*" +
            @"(?:필수|필요한)\s*증거(?:\s*조건)?" +
            @"|" +
            @"(?:필수|필요한)\s*증거(?:\s*조건)?\s*" +
            @"(?<total>[0-9][0-9,]*)\s*(?:개|건)" +
            @")\s*(?:중|가운데)\s*";

        // 수치가 상태 표현 앞이나 뒤에 위치하는 경우 지원
        string requiredPattern =
            requiredScope +
            @"(?:" +
            @"(?<part>[0-9][0-9,]*)\s*(?:개|건)" +
            @"(?:의\s*증거(?:\s*조건)?)?\s*" +
            @"(?:가|는|만|이)?\s*" +
            @"(?:미충족|충족되지\s*않)" +
            @"|" +
            @"(?:미충족(?:된)?|충족되지\s*않은)\s*" +
            @"(?<part>[0-9][0-9,]*)\s*(?:개|건)" +
            @")";

        foreach (string sentence in Regex.Split(
            text, @"[.!?\r\n;]+"))
        {
            foreach (Match match in Find(
                sentence, requiredPattern))
            {
                if (!int.TryParse(
                    match.Groups["total"].Value.Replace(",", ""),
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out int total) ||
                    !int.TryParse(
                    match.Groups["part"].Value.Replace(",", ""),
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out int part))
                {
                    return "InvalidRequiredEvidenceCount";
                }

                // 문장에 명시된 Action 범위 확인
                var scopedActions = input.Actions
                    .Where(action => Find(
                        sentence,
                        @"(?<![A-Za-z0-9])" +
                        Regex.Escape(action.ActionReference) +
                        @"(?![A-Za-z0-9]|-E)").Count > 0)
                    .ToArray();

                // 단일 Action 입력에서는 해당 집계 사용
                if (scopedActions.Length == 0 &&
                    input.Actions.Count == 1 &&
                    input.OmittedActionCount == 0)
                {
                    scopedActions = input.Actions.ToArray();
                }

                // 범위가 불명확한 수치 단정은 허용하지 않음
                if (scopedActions.Length != 1)
                    return "AmbiguousRequiredEvidenceScope";

                var action = scopedActions[0];

                if (total != action.RequiredEvidenceCount)
                    return "RequiredEvidenceCountMismatch";

                if (part != action.UnsatisfiedRequiredEvidenceCount)
                    return "UnsatisfiedEvidenceCountMismatch";
            }

            // 증거 선별 수와 실제 관측 수를 구분
            // 증거 조건, 필수 증거 및 수치 위치 변형 지원
            string observationScope =
                @"(?:" +
                @"[0-9][0-9,]*\s*(?:개|건)(?:의)?\s*" +
                @"(?:(?:필수|필요한)\s*)?" +
                @"(?:증거(?:\s*조건)?)?" +
                @"|" +
                @"(?:(?:필수|필요한)\s*)?" +
                @"증거(?:\s*조건)?\s*" +
                @"[0-9][0-9,]*\s*(?:개|건)" +
                @")\s*(?:중|가운데)\s*";

            string observationState =
                @"(?:관측되|관측됐|관측했|관측됨|" +
                @"관측되지|미관측|관측된)";

            // 관측 상태 앞에 수치가 등장하는 표현
            string observationAfterCount =
                observationScope +
                @"[0-9][0-9,]*\s*(?:개|건)" +
                @"(?:의\s*증거(?:\s*조건)?)?\s*" +
                @"(?:만|가|는|이|을|를)?\s*" +
                @"(?:실제로\s*)?" +
                observationState;

            // 관측 상태 뒤에 수치가 등장하는 표현
            string observationBeforeCount =
                observationScope +
                @"(?:실제로\s*)?" +
                @"(?:미관측(?:된)?|관측되지\s*않은|" +
                @"관측된|관측되었던)\s*" +
                @"[0-9][0-9,]*\s*(?:개|건)";

            // 현재 구조화 입력에는 실제 관측 수의
            // 독립적인 검증 기준이 없으므로 보수적으로 제외
            if (Find(sentence, observationAfterCount).Count > 0 ||
                Find(sentence, observationBeforeCount).Count > 0)
            {
                return "UnverifiedObservationCountClaim";
            }
        }

        return null;
    }

    // 개별 LLM 설명 블록을 검사
    public static string? Validate(
        AiAnalysisInput input,
        string text)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(text);

        // 표기 차이로 인한 일부 검사 누락 방지
        string normalized = text.Normalize(
            System.Text.NormalizationForm.FormKC);

        try
        {
            return ValidateReferences(input, normalized)
                ?? ValidateCounts(input, normalized)
                ?? ValidateActions(input, normalized)
                ?? ValidateEvidenceStates(input, normalized)
                ?? ValidateRiskClaims(input, normalized)
                ?? ValidateCountRelations(input, normalized)
                ?? ValidateEvidenceCountClaims(input, normalized);
        }
        catch (RegexMatchTimeoutException)
        {
            // 검사 시간 초과를 정상 통과로 처리하지 않음
            return "DataConsistencyCheckTimeout";
        }
    }

    // 불일치가 있는 LLM 설명만 제외
    public static string Protect(
        AiAnalysisInput input,
        string text)
    {
        string? error = Validate(input, text);

        if (error is null)
            return text;

        return "[데이터 일관성 보호] " +
            "LLM 보조 내용 제외: " + error +
            ". 기존 규칙 기반 분석 결과를 참고하십시오.";
    }
}