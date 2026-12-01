using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// 사용자 지정 MSI 로그를 읽기 전용으로 분석
public static class MsiExecutionLogAnalyzer
{
    private const long MaxLogSize =
        64L * 1024 * 1024;

    private const int MaxLines = 500000;
    private const int MaxLineLength = 65536;
    private const int MaxItems = 4096;

    private static readonly TimeSpan RegexTimeout =
        TimeSpan.FromMilliseconds(200);

    private const RegexOptions MatchOptions =
        RegexOptions.IgnoreCase |
        RegexOptions.CultureInvariant;

    // 제품 식별 정보
    private static readonly Regex ProductCodePattern =
        new(
            @"^\s*Property\([CS]\):\s*ProductCode\s*=\s*(\{[0-9a-f-]{36}\})\s*$",
            MatchOptions,
            RegexTimeout);

    // 로그에 기록된 속성
    private static readonly Regex PropertyPattern =
        new(
            @"^\s*Property\([CS]\):\s*(REINSTALL|REINSTALLMODE|REMOVE)\s*=\s*(.*?)\s*$",
            MatchOptions,
            RegexTimeout);

    // Windows Installer 종료 코드
    private static readonly Regex ExitCodePattern =
        new(
            @"\bMainEngineThread is returning\s+(\d+)\b",
            MatchOptions,
            RegexTimeout);

    // 작업 시작 기록
    private static readonly Regex ActionStartPattern =
        new(
            @"^\s*Action start\s+[\d:.]+:\s*([A-Za-z_][A-Za-z0-9_.-]{0,255})\.\s*$",
            MatchOptions,
            RegexTimeout);

    // 작업 종료 기록
    private static readonly Regex ActionEndPattern =
        new(
            @"^\s*Action ended\s+[\d:.]+:\s*([A-Za-z_][A-Za-z0-9_.-]{0,255})\.\s*Return value\s+(\d+)\.",
            MatchOptions,
            RegexTimeout);

    // CustomAction 예약 또는 호출 지표
    private static readonly Regex CustomActionPattern =
        new(
            @"\bCustomActionSchedule\(Action=([A-Za-z_][A-Za-z0-9_.-]{0,255})(?:,|\))",
            MatchOptions,
            RegexTimeout);

    private static readonly Regex ErrorPattern =
        new(
            @"(?:\bError\s+|오류\s+)\d{3,5}\b",
            MatchOptions,
            RegexTimeout);

    public static MsiExecutionLogResult Analyze(
        string? logPath,
        MsiExecutionOperation expectedOperation =
            MsiExecutionOperation.Unknown)
    {
        var result = new MsiExecutionLogResult();

        var session = result.Session;

        session.ExpectedOperation = expectedOperation;
        session.MsiLogPath = logPath ?? "";

        AddLimitations(session);

        // 기존 해시 모듈을 사용해 경로와 파일 상태 확인
        result.InitialHash =
            EvidenceFileHashAnalyzer.Analyze(
                logPath,
                EvidenceFileKind.MsiLog,
                MaxLogSize);

        if (!result.InitialHash.HashCollected)
        {
            SetHashFailure(
                session,
                result.InitialHash.Status);

            return result;
        }

        try
        {
            // 파일 내용을 수정하지 않고 읽기 전용으로 열기
            using (var stream = new FileStream(
                result.InitialHash.FilePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read))
            {
                if (stream.Length > MaxLogSize)
                {
                    result.CollectionLimitReached = true;

                    session.Status =
                        MsiExecutionSessionStatus.Partial;

                    session.MsiLogStatus =
                        MsiSessionEvidenceStatus.Partial;

                    session.Reason =
                        "로그 크기가 허용 범위를 초과했습니다.";

                    return result;
                }

                using var reader =
                    new StreamReader(
                        stream,
                        detectEncodingFromByteOrderMarks: true);

                // 로그의 전체 원문은 결과에 보관하지 않음
                while (true)
                {
                    string? line = reader.ReadLine();

                    if (line is null)
                    {
                        result.ReadCompleted = true;
                        break;
                    }

                    if (result.LinesRead >= MaxLines)
                    {
                        result.CollectionLimitReached = true;
                        break;
                    }

                    result.LinesRead++;

                    if (line.Length > MaxLineLength)
                    {
                        result.CollectionLimitReached = true;
                        break;
                    }

                    AnalyzeLine(line, result);
                }

                // 분석 종료 전 파일 크기 확인
                if (stream.Length > MaxLogSize)
                {
                    result.CollectionLimitReached = true;
                    result.ReadCompleted = false;
                }
            }

            // 분석 종료 후 동일 파일 경로의 해시 재수집
            result.FinalHash =
                EvidenceFileHashAnalyzer.Analyze(
                    result.InitialHash.FilePath,
                    EvidenceFileKind.MsiLog,
                    MaxLogSize);

            result.LogContentChanged =
                result.InitialHash.HashCollected &&
                result.FinalHash.HashCollected &&
                !result.BeforeAfterHashesMatched;

            if (!result.LogContentConsistencyObserved ||
                result.CollectionLimitReached)
            {
                session.Status =
                    MsiExecutionSessionStatus.Partial;

                session.MsiLogStatus =
                    MsiSessionEvidenceStatus.Partial;

                session.Reason =
                    "로그 읽기 또는 분석 전후 내용 일관성을 확인하지 못했습니다.";

                session.Warnings.Add(
                    "수집된 지표는 참고용이며 확정 결과로 사용하지 않습니다.");

                return result;
            }

            session.MsiLogSha256 =
                result.InitialHash.Sha256;

            session.OperationResult =
                ClassifyLogOperation(result);

            // 서로 다른 제품 코드가 존재하면 확정하지 않음
            if (result.ProductCodeCandidates.Count == 1)
            {
                session.ProductCode =
                    result.ProductCodeCandidates[0];
            }
            else if (result.ProductCodeCandidates.Count > 1)
            {
                session.Warnings.Add(
                    "서로 다른 ProductCode 후보가 기록되어 있습니다.");
            }

            // 종료 코드가 하나로 일치하는 경우에만 결과 분류
            if (result.ExitCodeCandidates.Count == 1)
            {
                session.ExitCode =
                    result.ExitCodeCandidates[0];

                session.Outcome =
                    ClassifyOutcome(session.ExitCode.Value);
            }
            else if (result.ExitCodeCandidates.Count > 1)
            {
                session.Warnings.Add(
                    "복수의 종료 코드가 기록되어 실행 결과를 확정하지 않습니다.");
            }

            session.CustomActionObservationCount =
                result.CustomActionNames.Count;

            if (expectedOperation !=
                    MsiExecutionOperation.Unknown &&
                session.OperationResult.OperationClassified &&
                !session.ExpectedOperationMatches)
            {
                session.Warnings.Add(
                    "사용자가 지정한 실행 유형과 로그 지표가 일치하지 않습니다.");
            }

            session.MsiLogStatus =
                result.CollectionLimitReached
                    ? MsiSessionEvidenceStatus.Partial
                    : MsiSessionEvidenceStatus.Available;

            // 로그 분석만으로 완전한 실행 세션을 확정하지 않음
            session.Status =
                result.LinesRead == 0
                    ? MsiExecutionSessionStatus.InsufficientEvidence
                    : MsiExecutionSessionStatus.Partial;

            session.Reason =
                result.LinesRead == 0
                    ? "로그 내용이 비어 있습니다."
                    : "로그 지표를 수집했습니다. 실행 세션 연결은 별도 검증이 필요합니다.";

            return result;
        }
        catch (UnauthorizedAccessException)
        {
            session.Status =
                MsiExecutionSessionStatus.AccessRestricted;

            session.MsiLogStatus =
                MsiSessionEvidenceStatus.AccessRestricted;

            session.Reason =
                "로그 파일에 접근할 수 없습니다.";
        }
        catch (System.Security.SecurityException)
        {
            session.Status =
                MsiExecutionSessionStatus.AccessRestricted;

            session.MsiLogStatus =
                MsiSessionEvidenceStatus.AccessRestricted;

            session.Reason =
                "보안 정책으로 로그 접근이 제한되었습니다.";
        }
        catch (FileNotFoundException)
        {
            session.Status =
                MsiExecutionSessionStatus.InsufficientEvidence;

            session.MsiLogStatus =
                MsiSessionEvidenceStatus.NotFound;

            session.Reason =
                "로그 파일을 찾을 수 없습니다.";
        }
        catch (DirectoryNotFoundException)
        {
            session.Status =
                MsiExecutionSessionStatus.InsufficientEvidence;

            session.MsiLogStatus =
                MsiSessionEvidenceStatus.NotFound;

            session.Reason =
                "로그 파일의 디렉터리를 찾을 수 없습니다.";
        }
        catch (Exception ex)
        {
            session.Status =
                MsiExecutionSessionStatus.Failed;

            session.MsiLogStatus =
                MsiSessionEvidenceStatus.Failed;

            // 원본 로그 및 민감한 예외 메시지 출력 방지
            session.Reason =
                $"로그 분석 실패: {ex.GetType().Name}";
        }

        return result;
    }

    // 개별 로그 행에서 필요한 지표만 추출
    private static void AnalyzeLine(
        string line,
        MsiExecutionLogResult result)
    {
        Match productMatch =
            ProductCodePattern.Match(line);

        if (productMatch.Success &&
            Guid.TryParse(
                productMatch.Groups[1].Value,
                out Guid productCode) &&
            productCode != Guid.Empty)
        {
            AddUnique(
                result.ProductCodeCandidates,
                productCode,
                result);
        }

        Match propertyMatch =
            PropertyPattern.Match(line);

        if (propertyMatch.Success)
        {
            string name =
                propertyMatch.Groups[1].Value
                    .ToUpperInvariant();

            string value =
                propertyMatch.Groups[2].Value.Trim();

            if (name == "REINSTALL" &&
                value.Length > 0)
            {
                result.ReinstallPropertyObserved = true;
            }

            if (name == "REINSTALLMODE" &&
                value.Length > 0)
            {
                result.ReinstallModeObserved = true;
            }

            if (name == "REMOVE" &&
                string.Equals(
                    value,
                    "ALL",
                    StringComparison.OrdinalIgnoreCase))
            {
                result.RemoveAllObserved = true;
            }
        }

        Match exitMatch =
            ExitCodePattern.Match(line);

        if (exitMatch.Success &&
            int.TryParse(
                exitMatch.Groups[1].Value,
                out int exitCode))
        {
            AddUnique(
                result.ExitCodeCandidates,
                exitCode,
                result);
        }

        Match actionStart =
            ActionStartPattern.Match(line);

        if (actionStart.Success)
        {
            string name =
                actionStart.Groups[1].Value;

            AddUnique(
                result.ActionStartNames,
                name,
                result);

            if (string.Equals(
                name,
                "INSTALL",
                StringComparison.OrdinalIgnoreCase))
            {
                result.InstallActionObserved = true;
            }
        }

        Match actionEnd =
            ActionEndPattern.Match(line);

        if (actionEnd.Success)
        {
            AddUnique(
                result.ActionEndNames,
                actionEnd.Groups[1].Value,
                result);

            if (actionEnd.Groups[2].Value == "3")
            {
                result.ReturnValueThreeCount++;
            }
        }

        Match customAction =
            CustomActionPattern.Match(line);

        if (customAction.Success)
        {
            AddUnique(
                result.CustomActionNames,
                customAction.Groups[1].Value,
                result);
        }

        // 권한 관련 지표만 저장하고 원문은 저장하지 않음
        if (Contains(line, "SECREPAIR:") &&
            Contains(line, "requiring elevation"))
        {
            result.ElevationRequirementObserved = true;

            AddUnique(
                result.SecurityIndicators,
                "ElevationRequirement",
                result);
        }

        if (Contains(line, "MSI_LUA:") &&
            Contains(
                line,
                "Credential prompt is required"))
        {
            result.CredentialPromptObserved = true;

            AddUnique(
                result.SecurityIndicators,
                "CredentialPromptRequired",
                result);
        }

        if (Contains(line, "MSI_LUA:") &&
            Contains(line, "Elevation prompt disabled"))
        {
            result.ElevationPromptDisabledObserved = true;

            AddUnique(
                result.SecurityIndicators,
                "ElevationPromptDisabled",
                result);
        }

        if (ErrorPattern.IsMatch(line))
        {
            result.ErrorIndicatorCount++;
        }
    }

    // 로그 속성 기반 실행 유형 후보 분류
    private static MsiExecutionOperationResult
        ClassifyLogOperation(
            MsiExecutionLogResult log)
    {
        var result = new MsiExecutionOperationResult
        {
            Source = MsiExecutionOperationSource.MsiLog
        };

        result.Limitations.Add(
            "로그 속성은 실행 유형의 지표이며 실제 명령줄과 수행 작업을 확정하지 않습니다.");

        if (log.InstallActionObserved)
        {
            result.Indicators.Add(
                "INSTALL action observed");
        }

        if (log.ReinstallModeObserved)
        {
            result.Indicators.Add(
                "REINSTALLMODE property observed");
        }

        if (log.ReinstallPropertyObserved)
        {
            result.Candidates.Add(
                MsiExecutionOperation.Repair);

            result.Indicators.Add(
                "REINSTALL property observed");
        }

        if (log.RemoveAllObserved)
        {
            result.Candidates.Add(
                MsiExecutionOperation.Uninstall);

            result.Indicators.Add(
                "REMOVE=ALL observed");
        }

        if (result.Candidates.Count > 1)
        {
            result.Operation =
                MsiExecutionOperation.Ambiguous;

            result.Status =
                MsiExecutionClassificationStatus
                    .ConflictingEvidence;

            result.Reason =
                "복구와 제거 관련 지표가 함께 기록되었습니다.";

            return result;
        }

        if (result.Candidates.Count == 1)
        {
            result.Operation = result.Candidates[0];

            result.Status =
                MsiExecutionClassificationStatus.Classified;

            result.Reason =
                "로그 속성에 기반한 실행 유형 후보입니다.";

            return result;
        }

        // INSTALL 작업은 설치 및 유지보수에 공통으로 사용됨
        // REINSTALLMODE 단독 기록도 복구 요청을 증명하지 않음
        result.Operation =
            MsiExecutionOperation.Unknown;

        result.Status =
            MsiExecutionClassificationStatus
                .InsufficientEvidence;

        result.Reason =
            "최초 설치와 유지보수를 구분할 명시적인 증거가 부족합니다.";

        return result;
    }

    // Windows Installer 종료 코드 분류
    private static MsiExecutionOutcome ClassifyOutcome(
        int exitCode)
    {
        return exitCode switch
        {
            0 => MsiExecutionOutcome.Success,

            3010 =>
                MsiExecutionOutcome.SuccessRebootRequired,

            1641 =>
                MsiExecutionOutcome.SuccessRebootInitiated,

            1602 =>
                MsiExecutionOutcome.Cancelled,

            _ => MsiExecutionOutcome.Failed
        };
    }

    // 해시 수집 실패 상태를 로그 상태로 변환
    private static void SetHashFailure(
        MsiExecutionSession session,
        EvidenceFileHashStatus status)
    {
        switch (status)
        {
            case EvidenceFileHashStatus.AccessRestricted:

                session.Status =
                    MsiExecutionSessionStatus.AccessRestricted;

                session.MsiLogStatus =
                    MsiSessionEvidenceStatus.AccessRestricted;

                break;

            case EvidenceFileHashStatus.NotFound:

                session.Status =
                    MsiExecutionSessionStatus.InsufficientEvidence;

                session.MsiLogStatus =
                    MsiSessionEvidenceStatus.NotFound;

                break;

            case EvidenceFileHashStatus.InvalidPath:
            case EvidenceFileHashStatus.UnsupportedPath:

                session.Status =
                    MsiExecutionSessionStatus.Invalid;

                session.MsiLogStatus =
                    MsiSessionEvidenceStatus.Invalid;

                break;

            case EvidenceFileHashStatus.SizeLimitExceeded:
            case EvidenceFileHashStatus.ChangedDuringRead:

                session.Status =
                    MsiExecutionSessionStatus.Partial;

                session.MsiLogStatus =
                    MsiSessionEvidenceStatus.Partial;

                break;

            default:

                session.Status =
                    MsiExecutionSessionStatus.Failed;

                session.MsiLogStatus =
                    MsiSessionEvidenceStatus.Failed;

                break;
        }

        session.Reason =
            $"로그 파일 해시 수집 상태: {status}";
    }

    // 중복 지표 제거 및 수집 개수 제한
    private static void AddUnique<T>(
        List<T> items,
        T value,
        MsiExecutionLogResult result)
    {
        if (items.Contains(value))
            return;

        if (items.Count >= MaxItems)
        {
            result.CollectionLimitReached = true;
            return;
        }

        items.Add(value);
    }

    private static bool Contains(
        string value,
        string keyword)
    {
        return value.Contains(
            keyword,
            StringComparison.OrdinalIgnoreCase);
    }

    private static void AddLimitations(
        MsiExecutionSession session)
    {
        session.Limitations.AddRange(
            new[]
            {
                "로그 속성은 실제 실행 명령줄의 증거를 대체하지 않습니다.",

                "INSTALL 작업만으로 최초 설치를 확정하지 않습니다.",

                "REINSTALLMODE 속성만으로 복구를 확정하지 않습니다.",

                "CustomAction 예약 기록은 실제 실행 성공을 증명하지 않습니다.",

                "종료 코드와 오류 지표는 서로 독립적으로 관리합니다.",

                "로그 해시 일치는 증거의 진위와 과거 실행 상태를 보증하지 않습니다.",

                "로그에 포함된 경로를 자동으로 열거나 실행하지 않습니다.",

                "실행 계정 및 시간 범위는 Sysmon 등 별도의 증거가 필요합니다.",

                "로그 경로 검증과 실제 읽기 사이의 파일 교체 가능성을 완전히 배제하지 못합니다.",

                "영문 Windows Installer 로그 형식을 중심으로 분석합니다.",

                "기존 위험 판정 및 비인가 권한상승 검증 상태를 변경하지 않습니다."
            });
    }
}
