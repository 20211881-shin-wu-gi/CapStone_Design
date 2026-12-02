namespace MSIRiskAnalyzer;

// 기존 분석 결과를 변경하지 않고 공통 증거로 변환
public static class DynamicEvidenceAdapter
{
    private static string CreateEvidenceId(
        DynamicEvidenceSource source)
    {
        // 현재 분석 내에서 사용할 고유 식별자
        return $"{source}:{Guid.NewGuid():N}";
    }

    // MSI 파일에서 유효한 ProductCode를 읽기
    private static string ReadProductCode(string? msiPath)
    {
        if (string.IsNullOrWhiteSpace(msiPath) ||
            !System.IO.File.Exists(msiPath))
            return "";

        try
        {
            string value = MsiIdentityReader.GetProductCode(msiPath);

            return Guid.TryParse(value, out Guid productCode) &&
                   productCode != Guid.Empty
                ? productCode.ToString("D").ToUpperInvariant()
                : "";
        }
        catch
        {
            return "";
        }
    }
    private static Guid? ParseGuid(string? value)
    {
        return Guid.TryParse(value, out Guid guid) &&
               guid != Guid.Empty
            ? guid
            : null;
    }

    private static string NormalizeKnownSid(
        string? account)
    {
        // 이름이 명확한 기본 서비스 계정만 변환
        return account?.Trim().ToUpperInvariant() switch
        {
            @"NT AUTHORITY\SYSTEM" or "S-1-5-18" =>
                "S-1-5-18",

            @"NT AUTHORITY\LOCAL SERVICE" or "S-1-5-19" =>
                "S-1-5-19",

            @"NT AUTHORITY\NETWORK SERVICE" or "S-1-5-20" =>
                "S-1-5-20",

            _ => ""
        };
    }

    private static DynamicEvidenceInfo Missing(
        DynamicEvidenceSource source,
        string description)
    {
        return new DynamicEvidenceInfo
        {
            EvidenceId = CreateEvidenceId(source),
            Source = source,
            Status = DynamicEvidenceStatus.NotCollected,
            Description = description
        };
    }

    // MSI 정적 분석 결과 변환
    public static DynamicEvidenceInfo FromStaticAnalysis(
        AnalysisResult? source)
    {
        if (source is null)
        {
            return Missing(
                DynamicEvidenceSource.MsiStaticAnalysis,
                "MSI 정적 분석 결과가 없습니다.");
        }

        var evidence = new DynamicEvidenceInfo
        {
            EvidenceId = CreateEvidenceId(
                DynamicEvidenceSource.MsiStaticAnalysis),

            Source = DynamicEvidenceSource.MsiStaticAnalysis,

            Status = DynamicEvidenceStatusMapper
                .FromStaticAnalysis(source.AnalysisStatus),

            SourceReference = "RiskAnalyzer",

            Description =
                $"CustomAction 분석: {source.AnalysisStatus}, " +
                $"고권한 후보: {source.IsElevatedCandidate}, " +
                $"기존 위험 판정: {source.Risk}",

            MsiPath = source.FilePath,
            ProductCode = ReadProductCode(source.FilePath),

            ActionName = source.ActionName,

            // 원본 명령줄을 파일 경로로 오인하지 않음
            TargetPath = source.LegacyValidatedFilePath,

            IsEstimatedPath = true,

            IsHistoricalEvidence = false,

            RuntimeExecutionObserved = false,

            UserWriteAccessObserved = false
        };

        evidence.Limitations.Add(
            "정적 분석은 실제 CustomAction 실행을 증명하지 않습니다.");

        evidence.Limitations.Add(
            "대상 경로는 기존 분석에서 확인한 경로이며 실제 실행 경로가 아닙니다.");

        if (!string.IsNullOrWhiteSpace(
            source.AnalysisLimitation))
        {
            evidence.Limitations.Add(
                source.AnalysisLimitation);
        }

        return evidence;
    }

    // CustomAction의 개별 ACL 분석 대상 변환
    public static DynamicEvidenceInfo FromAclTarget(
        CustomActionAclTargetResult? source,
        string msiPath = "",
        string actionName = "")
    {
        if (source is null)
        {
            return Missing(
                DynamicEvidenceSource.AclAnalysis,
                "ACL 분석 결과가 없습니다.");
        }

        DynamicEvidenceStatus status =
            DynamicEvidenceStatusMapper.FromAclInspection(
                source.Status);

        if (status == DynamicEvidenceStatus.Available &&
            (!source.StaticAclAnalysisPerformed ||
             source.PermissionResult is null))
        {
            status = DynamicEvidenceStatus.Partial;
        }

        bool restricted =
            status == DynamicEvidenceStatus.AccessRestricted;

        var evidence = new DynamicEvidenceInfo
        {
            EvidenceId = CreateEvidenceId(
                DynamicEvidenceSource.AclAnalysis),

            Source = DynamicEvidenceSource.AclAnalysis,

            Status = status,

            SourceReference = "CustomActionAclAnalyzer",

            Description =
                $"ACL 검사 상태: {source.Status}, " +
                $"정적 ACL 분석 수행: {source.StaticAclAnalysisPerformed}",

            MsiPath = msiPath,
            ProductCode = ReadProductCode(msiPath),

            ActionName = actionName,

            TargetPath =
                !restricted && source.PathValidated
                    ? source.InspectedPath
                    : "",

            IsEstimatedPath = true,

            IsHistoricalEvidence = false,

            RuntimeExecutionObserved = false,

            UserWriteAccessObserved = false
        };

        evidence.Limitations.Add(
            "현재 ACL 상태이며 과거 실행 당시의 권한 상태가 아닙니다.");

        evidence.Limitations.Add(
            "ACL 허용 지표는 실제 사용자 쓰기 권한 확인과 구분됩니다.");

        evidence.Limitations.Add(
            "MSI 및 CustomAction 식별 정보는 호출자가 제공한 분석 문맥입니다.");

        return evidence;
    }

    // 기존 실제 파일 접근 검사 결과 변환
    public static DynamicEvidenceInfo FromEffectiveAccess(
        EffectiveAccessResult? source,
        string msiPath = "",
        string actionName = "")
    {
        if (source is null)
        {
            return Missing(
                DynamicEvidenceSource.EffectiveAccess,
                "실제 접근 검사 결과가 없습니다.");
        }

        DynamicEvidenceStatus status = source.Status switch
        {
            EffectiveAccessStatus.Completed =>
                DynamicEvidenceStatus.Available,

            EffectiveAccessStatus.StandardUserRequired =>
                DynamicEvidenceStatus.NotCollected,

            EffectiveAccessStatus.NotTested =>
                DynamicEvidenceStatus.NotCollected,

            EffectiveAccessStatus.Failed =>
                DynamicEvidenceStatus.Failed,

            _ => DynamicEvidenceStatus.Invalid
        };

        bool writeObserved =
            source.Status == EffectiveAccessStatus.Completed &&
            !source.IsAdministrator &&
            !source.IsSystem &&
            source.WriteAccess == FileAccessStatus.Allowed;

        var evidence = new DynamicEvidenceInfo
        {
            EvidenceId = CreateEvidenceId(
                DynamicEvidenceSource.EffectiveAccess),

            Source = DynamicEvidenceSource.EffectiveAccess,

            Status = status,

            SourceReference = "EffectiveAccessAnalyzer",

            Description =
                $"접근 검사: {source.Status}, " +
                $"읽기: {source.ReadAccess}, " +
                $"쓰기: {source.WriteAccess}",

            MsiPath = msiPath,
            ProductCode = ReadProductCode(msiPath),

            ActionName = actionName,

            TargetPath = source.TargetPath,

            ExecutionUser = source.CurrentUser,

            ExecutionUserSid = source.UserSid,

            IsHistoricalEvidence = false,

            RuntimeExecutionObserved = false,

            UserWriteAccessObserved = writeObserved
        };

        evidence.Limitations.Add(
            "현재 분석 사용자 기준의 파일 접근 검사입니다.");

        evidence.Limitations.Add(
            "쓰기 핸들 열기 결과이며 실제 파일 내용은 변경하지 않았습니다.");

        evidence.Limitations.Add(
            "관리자 및 SYSTEM 여부만으로 계정의 전체 권한 상태를 확정하지 않습니다.");

        evidence.Limitations.Add(
            "삭제, 교체 및 과거 실행 시점의 쓰기 권한은 별도 검증이 필요합니다.");

        return evidence;
    }

    // MSI 로그 분석 결과 변환
    public static DynamicEvidenceInfo FromMsiLog(
        MsiLogResult? source)
    {
        if (source is null)
        {
            return Missing(
                DynamicEvidenceSource.MsiLog,
                "MSI 로그 분석 결과가 없습니다.");
        }

        var evidence = new DynamicEvidenceInfo
        {
            EvidenceId = CreateEvidenceId(
                DynamicEvidenceSource.MsiLog),

            Source = DynamicEvidenceSource.MsiLog,

            Status = DynamicEvidenceStatusMapper
                .FromMsiLog(source),

            SourceReference = source.FilePath,

            Description =
                $"MSI 로그 결과: {source.Result}, " +
                $"종료 코드: {source.ExitCode?.ToString() ?? "UNKNOWN"}",

            // 선택한 MSI가 아니라 로그에 기록된 경로 사용
            MsiPath = source.ProductPath,
            ProductCode = ReadProductCode(source.ProductPath),

            IsHistoricalEvidence = true,

            RuntimeExecutionObserved = false
        };

        evidence.Limitations.Add(
            "기존 MSI 로그 모델은 실행 세션의 구조화된 시각을 제공하지 않습니다.");

        evidence.Limitations.Add(
            "설치 성공 여부만으로 개별 CustomAction 실행을 확정하지 않습니다.");

        evidence.Limitations.Add(
            "로그에 기록된 경로는 MSI 파일 무결성을 보장하지 않습니다.");

        evidence.Limitations.Add(
            "ProductCode는 현재 경로의 MSI 파일에서 읽었으며 과거 실행 당시 패키지와의 동일성을 보장하지 않습니다.");

        return evidence;
    }

    // Canary 실행 증거 변환
    public static DynamicEvidenceInfo FromCanary(
        CanaryVerificationResult? source,
        TimeZoneInfo? sourceTimeZone = null)
    {
        if (source is null)
        {
            return Missing(
                DynamicEvidenceSource.Canary,
                "Canary 검증 결과가 없습니다.");
        }

        DynamicEvidenceStatus status =
            DynamicEvidenceStatusMapper.FromCanary(source);

        DateTimeOffset? timestamp = null;
        string timeReason = "실행 시각 비교를 수행하지 않았습니다.";

        if (status == DynamicEvidenceStatus.Available)
        {
            if (DynamicEvidenceTimeParser.TryParseUtc(
                source.ExecutionTime,
                sourceTimeZone,
                out DateTimeOffset utc,
                out timeReason))
            {
                timestamp = utc;
            }
            else
            {
                status = DynamicEvidenceStatus.Partial;
            }
        }

        bool observed =
            source.Verified &&
            (status == DynamicEvidenceStatus.Available ||
             status == DynamicEvidenceStatus.Partial);

        var evidence = new DynamicEvidenceInfo
        {
            EvidenceId = CreateEvidenceId(
                DynamicEvidenceSource.Canary),

            Source = DynamicEvidenceSource.Canary,

            Status = status,

            SourceReference = "CanaryVerifier",

            Description =
                $"Canary 검증 상태: {source.Status}",

            TargetPath = observed
                ? source.ScriptPath
                : "",

            ExecutionUser = observed
                ? source.ExecutionUser
                : "",

            ExecutionUserSid = observed
                ? NormalizeKnownSid(source.ExecutionUser)
                : "",

            TimestampUtc = timestamp,

            IsHistoricalEvidence = true,

            RuntimeExecutionObserved = observed
        };

        evidence.Limitations.Add(timeReason);

        evidence.Limitations.Add(
            "기존 Canary 검증 결과를 변환했으며 원본 증거를 다시 검증하지 않았습니다.");

        evidence.Limitations.Add(
            "과거 SYSTEM 실행 기록은 비인가 권한상승을 의미하지 않습니다.");

        return evidence;
    }

    // Sysmon 개별 이벤트 변환
    public static DynamicEvidenceInfo FromSysmonEvent(
        SysmonEventInfo? source)
    {
        if (source is null)
        {
            return Missing(
                DynamicEvidenceSource.Sysmon,
                "Sysmon 이벤트가 없습니다.");
        }

        Guid? processGuid = ParseGuid(
            source.ProcessGuid);

        Guid? parentGuid = ParseGuid(
            source.ParentProcessGuid);

        DynamicEvidenceStatus status =
            source.EventId > 0 &&
            string.Equals(
                source.ProviderName,
                "Microsoft-Windows-Sysmon",
                StringComparison.OrdinalIgnoreCase)
                ? DynamicEvidenceStatus.Available
                : DynamicEvidenceStatus.Invalid;

        DateTimeOffset? timestamp =
            source.TimestampUtc?.ToUniversalTime();

        if (status == DynamicEvidenceStatus.Available &&
            (!timestamp.HasValue ||
             !source.RecordId.HasValue ||
             string.IsNullOrWhiteSpace(source.Computer) ||
             !processGuid.HasValue ||
             source.Warnings.Count > 0))
        {
            status = DynamicEvidenceStatus.Partial;
        }

        // 이벤트별 대상 경로의 의미를 구분
        string targetPath = source.EventId switch
        {
            1 => source.Image,
            7 => source.ImageLoaded,
            11 or 23 or 26 => source.TargetFilename,
            _ => ""
        };

        var evidence = new DynamicEvidenceInfo
        {
            EvidenceId = CreateEvidenceId(
                DynamicEvidenceSource.Sysmon),

            Source = DynamicEvidenceSource.Sysmon,

            Status = status,

            SourceReference =
                $"{source.Channel} / RecordId: {source.RecordId}",

            Description =
                $"Sysmon Event ID: {source.EventId}",

            TargetPath = targetPath,

            ExecutionUser = source.User,

            ExecutionUserSid =
                NormalizeKnownSid(source.User),

            TimestampUtc = timestamp,

            ProcessGuid = processGuid,

            ParentProcessGuid = parentGuid,

            ComputerName = source.Computer,

            IsHistoricalEvidence = true,

            // 프로세스 생성 기록과 기타 이벤트 구분
            RuntimeExecutionObserved =
                source.EventId == 1 &&
                status != DynamicEvidenceStatus.Invalid &&
                timestamp.HasValue &&
                processGuid.HasValue &&
                !string.IsNullOrWhiteSpace(source.Image)
        };

        evidence.Limitations.Add(
            "Sysmon 이벤트 자체는 특정 MSI 실행 세션과의 연계를 보장하지 않습니다.");

        if (source.EventId == 1)
        {
            evidence.Limitations.Add(
                "대상 경로는 프로세스 이미지이며 스크립트 인자 경로와 다릅니다.");
        }

        if (source.EventId == 7)
        {
            evidence.Limitations.Add(
                "대상 경로는 로드된 이미지이며 실행 파일 경로와 다릅니다.");
        }

        if (source.EventId is 11 or 23 or 26)
        {
            evidence.Limitations.Add(
                "대상 경로는 파일 이벤트의 대상이며 프로세스 이미지와 다릅니다.");
        }

        if (source.EventId is 12 or 13 or 14)
        {
            evidence.Limitations.Add(
                "레지스트리 경로는 파일 경로 비교 대상에서 제외했습니다.");
        }

        if (source.EventDataUtcTime.HasValue &&
            timestamp.HasValue &&
            source.EventDataUtcTime.Value.ToUniversalTime() !=
                timestamp.Value)
        {
            evidence.Limitations.Add(
                "이벤트 데이터 시각과 이벤트 로그 기록 시각이 서로 다릅니다.");
        }

        foreach (string warning in source.Warnings)
        {
            evidence.Limitations.Add(warning);
        }

        // 원본 명령줄과 전체 EventData는 공통 모델에 복제하지 않음
        return evidence;
    }

    // Sysmon 수집 자체의 상태를 개별 이벤트와 분리
    public static DynamicEvidenceInfo FromSysmonCollection(
        SysmonCollectionResult? source)
    {
        if (source is null)
        {
            return Missing(
                DynamicEvidenceSource.Sysmon,
                "Sysmon 수집 결과가 없습니다.");
        }

        var evidence = new DynamicEvidenceInfo
        {
            EvidenceId = CreateEvidenceId(
                DynamicEvidenceSource.Sysmon),

            Source = DynamicEvidenceSource.Sysmon,

            Status = DynamicEvidenceStatusMapper
                .FromSysmonCollection(source.Status),

            SourceReference = source.LogName,

            Description =
                $"Sysmon 수집 상태: {source.Status}, " +
                $"수집 이벤트: {source.CollectedEventCount}, " +
                $"수집 제한 도달: {source.LimitReached}",

            RuntimeExecutionObserved = false
        };

        evidence.Limitations.Add(
            "수집 상태는 개별 프로세스 실행 증거가 아닙니다.");

        foreach (string limitation in source.Limitations)
        {
            evidence.Limitations.Add(limitation);
        }

        return evidence;
    }

    // Sysmon 수집 상태와 개별 이벤트를 함께 변환
    public static List<DynamicEvidenceInfo> FromSysmonEvents(
        SysmonCollectionResult? source)
    {
        var results = new List<DynamicEvidenceInfo>
        {
            FromSysmonCollection(source)
        };

        if (source is null)
            return results;

        foreach (SysmonEventInfo item in source.Events)
        {
            results.Add(FromSysmonEvent(item));
        }

        return results;
    }
}
