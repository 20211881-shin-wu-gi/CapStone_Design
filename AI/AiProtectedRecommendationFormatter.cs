namespace MSIRiskAnalyzer;

// 기존 증거와 검증 상태를 기반으로 추가 확인 방안 생성
public static class AiProtectedRecommendationFormatter
{
    public const string FormatterVersion = "1.4.0";

    public static IReadOnlyList<string> Build(
        AiAnalysisInput input,
        IReadOnlyList<string> aiRecommendations)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(aiRecommendations);

        var recommendations = new List<string>();

        var seen = new HashSet<string>(
            StringComparer.Ordinal);

        // 동일한 대응 방안의 중복 출력 방지
        void Add(string text)
        {
            if (seen.Add(text))
            {
                recommendations.Add(text);
            }
        }

        // 실제 AI 입력에 포함된 CustomAction만 사용
        foreach (var action in input.Actions)
        {
            string reference = action.ActionReference;

            // 고권한 실행 후보와 실제 실행 여부 구분
            if (action.IsElevatedCandidate)
            {
                Add(
                    $"[규칙 기반 추가 검증] CustomAction {reference}: " +
                    "고권한 실행 후보의 실제 실행 계정과 " +
                    "실행 증거를 승인된 검증 환경에서 확인하십시오. " +
                    "후보 분류만으로 권한상승 성공을 판단하지 마십시오.");
            }

            // 쓰기 접근 확인이 제한된 증거 선별
            var restrictedWrite = action.Evidence
                .Where(e =>
                    e.Kind.ToString() == "EffectiveWriteAccess" &&
                    e.Status.ToString() == "AccessRestricted")
                .Select(e => e.EvidenceReference)
                .ToArray();

            if (restrictedWrite.Length > 0)
            {
                Add(
                    $"[규칙 기반 추가 검증] CustomAction {reference} " +
                    $"({string.Join(", ", restrictedWrite)}): " +
                    "원본 분석에서 해당 증거의 대상 경로와 " +
                    "검사 사용자 정보를 확인한 뒤 ACL 및 " +
                    "유효 쓰기 권한을 비파괴적으로 재검토하십시오. " +
                    "접근 제한을 쓰기 권한 허용 또는 부재로 " +
                    "단정하지 마십시오.");
            }

            // 접근 제한된 과거 실행 증거 선별
            var restrictedHistory = action.Evidence
                .Where(e =>
                    e.Kind.ToString() == "HistoricalExecution" &&
                    e.Status.ToString() == "AccessRestricted")
                .Select(e => e.EvidenceReference)
                .ToArray();

            if (restrictedHistory.Length > 0)
            {
                Add(
                    $"[규칙 기반 추가 검증] CustomAction {reference} " +
                    $"({string.Join(", ", restrictedHistory)}): " +
                    "과거 실행 기록의 존재 여부를 먼저 확인하십시오. " +
                    "기록이 존재하고 정당한 접근 권한이 확보된 경우 " +
                    "기록의 내용과 관련 실행 정보를 검토하십시오.");
            }

            // 추정 경로와 실제 접근 경로 구분
            var estimatedPaths = action.Evidence
                .Where(e => e.IsEstimatedPath)
                .Select(e => e.EvidenceReference)
                .ToArray();

            if (estimatedPaths.Length > 0)
            {
                Add(
                    $"[규칙 기반 추가 검증] CustomAction {reference} " +
                    $"({string.Join(", ", estimatedPaths)}): " +
                    "추정 경로와 실제 접근 경로의 일치 여부를 " +
                    "기존 로그 및 승인된 관측 자료로 확인하십시오.");
            }

            // 원본 분석에서 확인된 증거 충돌 검토
            if (action.ConflictingEvidenceCount > 0 ||
                action.Evidence.Any(e => e.HasConflict))
            {
                Add(
                    $"[규칙 기반 추가 검증] CustomAction {reference}: " +
                    "충돌하는 증거의 출처, 수집 시점 및 " +
                    "분석 대상의 일치 여부를 재검토하십시오.");
            }

            // 필수 증거가 충족되지 않은 상태
            if (action.UnsatisfiedRequiredEvidenceCount > 0)
            {
                Add(
                    $"[규칙 기반 추가 검증] CustomAction {reference}: " +
                    $"미충족 필수 증거 " +
                    $"{action.UnsatisfiedRequiredEvidenceCount}개에 대해 " +
                    "원본 분석 결과의 미충족 원인을 확인하고 " +
                    "필요한 증거를 추가 검토하십시오.");
            }

            // 접근 제한을 이유로 권한을 임의 완화하지 않음
            if (action.AccessRestrictedEvidenceCount > 0 ||
                action.Evidence.Any(e =>
                    e.Status.ToString() == "AccessRestricted"))
            {
                Add(
                    $"[규칙 기반 추가 검증] CustomAction {reference}: " +
                    "접근 제한된 증거는 승인된 검사 권한과 " +
                    "기존 보안 정책을 유지하면서 재검토하십시오. " +
                    "증거 수집만을 목적으로 운영 환경의 " +
                    "ACL이나 보안 설정을 임의로 완화하지 마십시오.");
            }
        }

        // 실행 세션 연관성 미검증 상태
        if (!input.ExecutionSessionVerified)
        {
            Add(
                "[규칙 기반 추가 검증] 실행 세션 연관성: " +
                "확보 가능한 증거의 수집 시점과 분석 대상, " +
                "CustomAction 및 실행 세션의 연관성을 " +
                "추가로 확인하십시오.");
        }

        // 증거 진위 미검증 상태
        if (!input.EvidenceAuthenticityVerified)
        {
            Add(
                "[규칙 기반 추가 검증] 증거 진위: " +
                "증거의 출처와 무결성, 수집 환경을 확인하고 " +
                "검증되지 않은 기록을 확정적 근거로 사용하지 마십시오.");
        }

        // 비인가 권한상승 미검증 상태
        if (!input.UnauthorizedPrivilegeEscalationVerified)
        {
            Add(
                "[규칙 기반 추가 검증] 비인가 권한상승: " +
                "기존 규칙 기반 분석과 승인된 검증 자료를 통해 " +
                "실제 권한상승 여부를 추가 확인하십시오. " +
                "정적 분석만으로 실제 권한상승 성공 여부를 " +
                "확정할 수 없습니다. " +
                "승인된 격리 환경에서 실행 계정, 실행 세션, " +
                "대상 경로 및 관측 증거의 연관성을 확인하십시오. " +
                "미검증 상태를 성공 또는 실패로 단정하지 마십시오.");
        }

        // AI 입력에서 제외된 정보의 원본 검토
        if (input.SelectionLimitReached ||
            input.OmittedActionCount > 0 ||
            input.OmittedEvidenceCount > 0)
        {
            Add(
                "[규칙 기반 추가 검증] 분석 범위: " +
                "AI 입력에서 제외된 정보는 원본 분석 보고서에서 " +
                "확인하고 선별된 AI 설명만으로 전체 패키지의 " +
                "안전성을 판단하지 마십시오.");
        }

        // 추가 검증 조건이 없는 경우에도 안전성 단정 금지
        if (recommendations.Count == 0)
        {
            Add(
                "[규칙 기반 추가 검증] 기존 분석 결과와 " +
                "증거를 검토하십시오. 현재 입력만으로 " +
                "전체 패키지의 안전성을 보장하지 않습니다.");
        }

        // LLM 제안의 검증 방법과 증거 상태를 제한적으로 검사
        bool restrictedEvidenceObserved =
            input.AccessRestrictedActionCount > 0 ||
            input.Actions.Any(action =>
                action.AccessRestrictedEvidenceCount > 0 ||
                action.Evidence.Any(e =>
                    e.Status.ToString() == "AccessRestricted"));

        string ProtectRecommendation(string text)
        {
            string normalized = text.Normalize(
                System.Text.NormalizationForm.FormKC);

            // 정적 분석만으로 실제 권한상승 검증을 완료한다는
            // 잘못된 검증 방법을 제한적으로 차단
            bool staticOnlyClaim =
                System.Text.RegularExpressions.Regex.IsMatch(
                    normalized,
                    @"정적\s*분석(?:만으로|으로|을\s*통해|을\s*통한|을\s*수행하여|으로써)" +
                    @"[^.!?\r\n]{0,80}권한\s*상승" +
                    @"[^.!?\r\n]{0,50}(?:검증|확인)" +
                    @"[^.!?\r\n]{0,30}(?:완료|확정|입증|성공)",
                    System.Text.RegularExpressions.RegexOptions.CultureInvariant,
                    TimeSpan.FromMilliseconds(200));

            if (staticOnlyClaim)
            {
                return "[검증 방법 보호] LLM 보조 제안 제외: " +
                    "정적 분석만으로 실제 권한상승 검증을 " +
                    "완료할 수 없습니다.";
            }

            // 접근 제한이 관측되지 않은 입력에서
            // 접근 제한 상태를 전제로 한 제안을 보수적으로 제외
            if (!restrictedEvidenceObserved &&
                System.Text.RegularExpressions.Regex.IsMatch(
                    normalized,
                    @"접근\s*제한(?:된|되어\s*있는|\s*상태)",
                    System.Text.RegularExpressions.RegexOptions.CultureInvariant,
                    TimeSpan.FromMilliseconds(200)))
            {
                return "[증거 상태 보호] LLM 보조 제안 제외: " +
                    "현재 입력에서 접근 제한 증거가 확인되지 않았습니다. " +
                    "원본 분석의 증거 상태를 먼저 확인하십시오.";
            }

            return AiOutputSafetyFilter.Protect(
                AiDataConsistencyValidator.Protect(input, text));
        }

        // LLM 대응 방안은 별도의 미검증 보조 제안으로 유지
        foreach (string item in aiRecommendations
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Select(x => x.Trim())
            .Distinct(StringComparer.Ordinal)
            .Take(3))
        {
            string protectedRecommendation =
                ProtectRecommendation(item);

            // 사실과 일치하지 않는 LLM 제안만 개별 제외
            string? validationError =
                AiFactConsistencyValidator.ValidateRecommendationClaims(
                    input,
                    protectedRecommendation);

            if (validationError != null)
                continue;

            Add(
                "[LLM 보조 제안 - 의미 정확성 미검증] " +
                protectedRecommendation);
        }

        return Array.AsReadOnly(
            recommendations.ToArray());
    }
}