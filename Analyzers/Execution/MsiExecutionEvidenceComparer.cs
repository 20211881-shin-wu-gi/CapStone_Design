namespace MSIRiskAnalyzer;

// 설치 및 복구 로그의 관측 지표를 비교하는 읽기 전용 분석기
public static class MsiExecutionEvidenceComparer
{
    public static MsiExecutionEvidenceComparisonResult Compare(
        MsiExecutionLogResult? install,
        MsiExecutionLogResult? repair)
    {
        var result =
            new MsiExecutionEvidenceComparisonResult();

        AddLimitations(result);

        if (install is null || repair is null)
        {
            result.Status =
                MsiExecutionEvidenceComparisonSummary
                    .InsufficientEvidence;

            result.Reason =
                "설치 또는 복구 로그 분석 결과가 없습니다.";

            return result;
        }

        result.InstallSessionId =
            install.Session.SessionId;

        result.RepairSessionId =
            repair.Session.SessionId;

        // 동일 분석 객체 또는 동일 세션의 자기 비교 방지
        if (ReferenceEquals(install, repair) ||
            install.Session.SessionId ==
                repair.Session.SessionId)
        {
            return Invalid(
                result,
                "동일 실행 세션은 비교할 수 없습니다.");
        }

        // 사용자 지정 비교 역할 확인
        if (install.Session.ExpectedOperation !=
                MsiExecutionOperation.Install ||
            repair.Session.ExpectedOperation !=
                MsiExecutionOperation.Repair)
        {
            return Invalid(
                result,
                "설치 및 복구 세션의 지정 역할이 올바르지 않습니다.");
        }

        // 동일 경로의 로그를 양쪽 세션으로 사용하는 경우 차단
        if (!string.IsNullOrWhiteSpace(
                install.Session.MsiLogPath) &&
            string.Equals(
                install.Session.MsiLogPath,
                repair.Session.MsiLogPath,
                StringComparison.OrdinalIgnoreCase))
        {
            return Invalid(
                result,
                "동일 로그 경로를 두 실행 세션에 사용할 수 없습니다.");
        }

        bool installUsable = IsUsable(install);
        bool repairUsable = IsUsable(repair);

        if (!installUsable || !repairUsable)
        {
            bool restricted =
                install.Session.MsiLogStatus ==
                    MsiSessionEvidenceStatus.AccessRestricted ||
                repair.Session.MsiLogStatus ==
                    MsiSessionEvidenceStatus.AccessRestricted;

            result.Checks.Add(
                new MsiExecutionEvidenceCheck
                {
                    Name = "LogAvailability",

                    InstallValue =
                        install.Session.MsiLogStatus.ToString(),

                    RepairValue =
                        repair.Session.MsiLogStatus.ToString(),

                    Status = restricted
                        ? MsiExecutionEvidenceComparisonStatus
                            .AccessRestricted
                        : MsiExecutionEvidenceComparisonStatus
                            .InsufficientEvidence,

                    Reason =
                        "두 로그의 완전한 관측 자료를 확보하지 못했습니다."
                });

            result.Status =
                MsiExecutionEvidenceComparisonSummary
                    .InsufficientEvidence;

            result.Reason =
                "로그 수집 상태 또는 내용 일관성이 비교 조건을 충족하지 않습니다.";

            return result;
        }

        // 경로가 다르더라도 로그 내용이 동일하면 독립 비교 제한
        if (string.Equals(
                install.Session.MsiLogSha256,
                repair.Session.MsiLogSha256,
                StringComparison.OrdinalIgnoreCase))
        {
            return Invalid(
                result,
                "두 로그의 SHA-256이 동일하여 독립 실행 로그로 비교하지 않습니다.");
        }

        // 명시적으로 다른 제품의 로그는 비교하지 않음
        if (install.Session.ProductCode.HasValue &&
            repair.Session.ProductCode.HasValue &&
            install.Session.ProductCode.Value !=
                repair.Session.ProductCode.Value)
        {
            return Invalid(
                result,
                "설치 및 복구 로그의 ProductCode가 서로 다릅니다.");
        }

        // 로그 지표와 지정 역할의 명시적인 충돌 확인
        if (HasOperationConflict(install) ||
            HasOperationConflict(repair))
        {
            return Invalid(
                result,
                "실행 유형 지표가 지정 역할과 충돌합니다.");
        }

        result.Warnings.Add(
            "지정된 설치 및 복구 역할은 실제 실행 유형의 독립적인 검증 결과가 아닙니다.");

        result.Warnings.Add(
            "동일 ProductCode만으로 동일 MSI 패키지 내용을 보증하지 않습니다.");

        // 제품 코드 관측 비교
        AddCheck(
            result,
            "ProductCodeObservation",
            install.Session.ProductCode?.ToString("B"),
            repair.Session.ProductCode?.ToString("B"));

        // 종료 코드 비교
        AddCheck(
            result,
            "ExitCode",
            install.Session.ExitCode?.ToString(),
            repair.Session.ExitCode?.ToString());

        // 실행 결과 비교
        AddCheck(
            result,
            "ExecutionOutcome",
            GetOutcome(install),
            GetOutcome(repair));

        // 권한 관련 로그 지표 비교
        AddIndicatorCheck(
            result,
            "ElevationRequirement",
            install.ElevationRequirementObserved,
            repair.ElevationRequirementObserved);

        AddIndicatorCheck(
            result,
            "CredentialPrompt",
            install.CredentialPromptObserved,
            repair.CredentialPromptObserved);

        AddIndicatorCheck(
            result,
            "ElevationPromptDisabled",
            install.ElevationPromptDisabledObserved,
            repair.ElevationPromptDisabledObserved);

        // 재설치 관련 속성 관측 비교
        AddIndicatorCheck(
            result,
            "ReinstallProperty",
            install.ReinstallPropertyObserved,
            repair.ReinstallPropertyObserved);

        AddIndicatorCheck(
            result,
            "ReinstallMode",
            install.ReinstallModeObserved,
            repair.ReinstallModeObserved);

        // 오류 지표 개수 비교
        AddCheck(
            result,
            "ErrorIndicatorCount",
            install.ErrorIndicatorCount.ToString(),
            repair.ErrorIndicatorCount.ToString());

        AddCheck(
            result,
            "ReturnValueThreeCount",
            install.ReturnValueThreeCount.ToString(),
            repair.ReturnValueThreeCount.ToString());

        // 작업 이름은 실제 실행 횟수가 아닌 고유 관측 이름으로 비교
        result.ActionComparisons.Add(
            CompareActions(
                "CustomActionSchedule",
                install.CustomActionNames,
                repair.CustomActionNames));

        result.ActionComparisons.Add(
            CompareActions(
                "ActionStart",
                install.ActionStartNames,
                repair.ActionStartNames));

        result.ActionComparisons.Add(
            CompareActions(
                "ActionEnd",
                install.ActionEndNames,
                repair.ActionEndNames));

        // 통합 비교 상태 결정
        if (result.UnavailableCount > 0)
        {
            result.Status =
                result.MatchCount > 0 ||
                result.DifferenceCount > 0
                    ? MsiExecutionEvidenceComparisonSummary.Partial
                    : MsiExecutionEvidenceComparisonSummary
                        .InsufficientEvidence;

            result.Reason =
                "일부 비교 항목의 관측 증거가 부족합니다.";
        }
        else if (result.DifferenceCount > 0)
        {
            result.Status =
                MsiExecutionEvidenceComparisonSummary
                    .DifferencesObserved;

            result.Reason =
                "설치 및 복구 로그의 관측 지표에서 차이가 발견되었습니다.";
        }
        else
        {
            result.Status =
                MsiExecutionEvidenceComparisonSummary
                    .ObservationsMatched;

            result.Reason =
                "비교 가능한 로그 관측 지표가 일치합니다.";
        }

        return result;
    }

    // 완전하게 읽었으며 해시 비교가 가능한 로그만 사용
    private static bool IsUsable(
        MsiExecutionLogResult log)
    {
        return log.Session.MsiLogStatus ==
                   MsiSessionEvidenceStatus.Available &&
               log.Session.Status ==
                   MsiExecutionSessionStatus.Partial &&
               log.LogContentConsistencyObserved &&
               !log.CollectionLimitReached &&
               log.LinesRead > 0 &&
               log.Session.MsiLogSha256.Length == 64 &&
               (log.ExitCodeCandidates.Count > 0 ||
                log.ActionStartNames.Count > 0 ||
                log.ActionEndNames.Count > 0);
    }

    private static bool HasOperationConflict(
        MsiExecutionLogResult log)
    {
        var operation = log.Session.OperationResult;

        if (operation is null)
            return false;

        if (operation.Status ==
            MsiExecutionClassificationStatus
                .ConflictingEvidence)
        {
            return true;
        }

        return operation.OperationClassified &&
               operation.Operation !=
                   log.Session.ExpectedOperation;
    }

    private static string? GetOutcome(
        MsiExecutionLogResult log)
    {
        return log.Session.Outcome ==
                   MsiExecutionOutcome.Unknown
            ? null
            : log.Session.Outcome.ToString();
    }

    // 값이 없는 경우 정상 일치로 처리하지 않음
    private static void AddCheck(
        MsiExecutionEvidenceComparisonResult result,
        string name,
        string? installValue,
        string? repairValue)
    {
        var check = new MsiExecutionEvidenceCheck
        {
            Name = name,
            InstallValue = installValue ?? "Unknown",
            RepairValue = repairValue ?? "Unknown"
        };

        if (string.IsNullOrWhiteSpace(installValue) ||
            string.IsNullOrWhiteSpace(repairValue))
        {
            check.Status =
                MsiExecutionEvidenceComparisonStatus
                    .InsufficientEvidence;

            check.Reason =
                "한쪽 이상의 관측값이 제공되지 않았습니다.";
        }
        else if (string.Equals(
                     installValue,
                     repairValue,
                     StringComparison.Ordinal))
        {
            check.Status =
                MsiExecutionEvidenceComparisonStatus.Match;

            check.Reason =
                "수집된 관측값이 일치합니다.";
        }
        else
        {
            check.Status =
                MsiExecutionEvidenceComparisonStatus
                    .DifferenceObserved;

            check.Reason =
                "수집된 관측값에 차이가 있습니다.";
        }

        result.Checks.Add(check);
    }

    // 실제 발생 여부가 아닌 로그 지표의 관측 여부 비교
    private static void AddIndicatorCheck(
        MsiExecutionEvidenceComparisonResult result,
        string name,
        bool installObserved,
        bool repairObserved)
    {
        AddCheck(
            result,
            name,
            installObserved
                ? "Observed"
                : "NotObserved",
            repairObserved
                ? "Observed"
                : "NotObserved");
    }

    // MSI 작업 식별자의 대소문자를 유지하여 비교
    private static MsiExecutionActionComparison CompareActions(
        string category,
        IEnumerable<string> install,
        IEnumerable<string> repair)
    {
        var result =
            new MsiExecutionActionComparison
            {
                Category = category
            };

        var installSet = new HashSet<string>(
            install,
            StringComparer.Ordinal);

        var repairSet = new HashSet<string>(
            repair,
            StringComparer.Ordinal);

        result.CommonObservations.AddRange(
            installSet
                .Intersect(
                    repairSet,
                    StringComparer.Ordinal)
                .OrderBy(
                    x => x,
                    StringComparer.Ordinal));

        result.InstallOnlyObservations.AddRange(
            installSet
                .Except(
                    repairSet,
                    StringComparer.Ordinal)
                .OrderBy(
                    x => x,
                    StringComparer.Ordinal));

        result.RepairOnlyObservations.AddRange(
            repairSet
                .Except(
                    installSet,
                    StringComparer.Ordinal)
                .OrderBy(
                    x => x,
                    StringComparer.Ordinal));

        if (installSet.Count == 0 &&
            repairSet.Count == 0)
        {
            result.Status =
                MsiExecutionEvidenceComparisonStatus
                    .InsufficientEvidence;

            result.Reason =
                "양쪽 로그에서 해당 작업 기록을 관측하지 못했습니다.";
        }
        else if (result.InstallOnlyCount > 0 ||
                 result.RepairOnlyCount > 0)
        {
            result.Status =
                MsiExecutionEvidenceComparisonStatus
                    .DifferenceObserved;

            result.Reason =
                "작업 이름의 관측 집합에 차이가 있습니다.";
        }
        else
        {
            result.Status =
                MsiExecutionEvidenceComparisonStatus.Match;

            result.Reason =
                "관측된 작업 이름 집합이 일치합니다.";
        }

        return result;
    }

    private static MsiExecutionEvidenceComparisonResult Invalid(
        MsiExecutionEvidenceComparisonResult result,
        string reason)
    {
        result.Status =
            MsiExecutionEvidenceComparisonSummary.InvalidInput;

        result.Reason = reason;

        return result;
    }

    private static void AddLimitations(
        MsiExecutionEvidenceComparisonResult result)
    {
        result.Limitations.AddRange(
            new[]
            {
                "이 분석은 두 로그에서 관측된 지표를 비교합니다.",

                "로그에 기록되지 않은 작업을 실제 미실행으로 판단하지 않습니다.",

                "CustomAction 예약 기록은 실제 실행 성공을 증명하지 않습니다.",

                "고유 작업 이름 비교는 실행 횟수와 실행 순서 비교가 아닙니다.",

                "오류 지표 개수는 실제 오류 발생 횟수와 다를 수 있습니다.",

                "양쪽 로그의 동일한 미관측 상태는 실제 행위의 동일성을 증명하지 않습니다.",

                "동일 ProductCode는 동일 패키지 내용의 충분한 증거가 아닙니다.",

                "실행 계정 및 SYSTEM 프로세스 비교는 별도 Sysmon 증거가 필요합니다.",

                "분석 전후 로그 해시 일치는 증거의 진위를 보증하지 않습니다.",

                "관측 지표의 차이는 비인가 권한상승의 확정 증거가 아닙니다.",

                "기존 위험 판정 및 검증 상태를 변경하지 않습니다."
            });
    }
}
