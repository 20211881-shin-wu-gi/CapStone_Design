namespace MSIRiskAnalyzer;

// 기존 분석 결과를 읽기 전용으로 비교하는 엔진
public static class DynamicEvidenceCorrelationAnalyzer
{
    public static DynamicEvidenceCorrelationResult Compare(
        DynamicEvidenceInfo? first,
        DynamicEvidenceInfo? second,
        TimeSpan? timeTolerance = null)
    {
        var result = new DynamicEvidenceCorrelationResult
        {
            FirstEvidenceId = first?.EvidenceId ?? "",
            SecondEvidenceId = second?.EvidenceId ?? ""
        };

        result.Limitations.Add(
            "증거 값의 일치는 동일 실행 세션의 확정 증거가 아닙니다.");

        result.Limitations.Add(
            "현재 ACL 상태는 과거 실행 당시의 ACL 상태를 보장하지 않습니다.");

        result.Limitations.Add(
            "증거 원본의 무결성 및 생성 주체는 별도로 검증해야 합니다.");

        result.Limitations.Add(
            "비교 결과는 기존 위험 판정을 변경하지 않습니다.");

        TimeSpan tolerance =
            timeTolerance ?? TimeSpan.FromMinutes(2);

        // 비교 입력 및 시간 허용 범위 검증
        if (first is null || second is null ||
            tolerance < TimeSpan.Zero ||
            tolerance > TimeSpan.FromMinutes(10))
        {
            result.Status = DynamicEvidenceAnalysisStatus.Invalid;
            result.Reason = "비교 입력 또는 시간 허용 범위가 유효하지 않습니다.";
            return result;
        }

        if (string.IsNullOrWhiteSpace(first.EvidenceId) ||
            string.IsNullOrWhiteSpace(second.EvidenceId) ||
            string.Equals(
                first.EvidenceId,
                second.EvidenceId,
                StringComparison.Ordinal) ||
            first.Source == DynamicEvidenceSource.Unknown ||
            second.Source == DynamicEvidenceSource.Unknown ||
            !Enum.IsDefined(first.Source) ||
            !Enum.IsDefined(second.Source) ||
            !Enum.IsDefined(first.Status) ||
            !Enum.IsDefined(second.Status))
        {
            result.Status = DynamicEvidenceAnalysisStatus.Invalid;
            result.Reason = "증거 식별자 또는 출처가 유효하지 않습니다.";
            return result;
        }

        // 접근 제한은 증거 불일치와 구분
        if (first.Status == DynamicEvidenceStatus.AccessRestricted ||
            second.Status == DynamicEvidenceStatus.AccessRestricted)
        {
            result.Status =
                DynamicEvidenceAnalysisStatus.AccessRestricted;

            result.Reason = "일부 증거에 대한 조회 권한이 부족합니다.";
            return result;
        }

        if (first.Status == DynamicEvidenceStatus.Invalid ||
            second.Status == DynamicEvidenceStatus.Invalid)
        {
            result.Status = DynamicEvidenceAnalysisStatus.Invalid;
            result.Reason = "유효하지 않은 증거가 포함되어 있습니다.";
            return result;
        }

        if (!IsAvailable(first.Status) ||
            !IsAvailable(second.Status))
        {
            result.Status =
                DynamicEvidenceAnalysisStatus.InsufficientEvidence;

            result.Reason = "비교 가능한 증거가 충분하지 않습니다.";
            return result;
        }

        CompareTime(first, second, tolerance, result);

        ComparePath(
            DynamicCorrelationKind.MsiPath,
            first.MsiPath,
            second.MsiPath,
            result);

        CompareGuidText(
            DynamicCorrelationKind.ProductCode,
            first.ProductCode,
            second.ProductCode,
            result);

        CompareText(
            DynamicCorrelationKind.ActionName,
            first.ActionName,
            second.ActionName,
            StringComparison.Ordinal,
            result);

        ComparePath(
            DynamicCorrelationKind.TargetPath,
            first.TargetPath,
            second.TargetPath,
            result);

        if (first.IsEstimatedPath || second.IsEstimatedPath)
        {
            result.Limitations.Add(
                "추정 경로의 일치는 실제 실행 경로 검증을 의미하지 않습니다.");
        }

        CompareText(
            DynamicCorrelationKind.ComputerName,
            first.ComputerName,
            second.ComputerName,
            StringComparison.OrdinalIgnoreCase,
            result);

        CompareUser(first, second, result);

        CompareProcess(first, second, result);

        // 개별 비교 결과를 종합하되 실행 검증과 분리
        if (result.InvalidEvidenceCount > 0)
        {
            result.Status = DynamicEvidenceAnalysisStatus.Invalid;
            result.Reason = "일부 비교 값의 형식이 유효하지 않습니다.";
        }
        else if (result.MismatchCount > 0)
        {
            result.Status =
                DynamicEvidenceAnalysisStatus.ConflictingIndicators;

            result.Reason = "일부 증거 값에서 차이가 확인되었습니다.";
        }
        else if (result.MatchCount > 0)
        {
            result.Status =
                DynamicEvidenceAnalysisStatus.ConsistentIndicators;

            result.Reason = "일부 증거 값이 일치합니다.";
        }
        else
        {
            result.Status =
                DynamicEvidenceAnalysisStatus.InsufficientEvidence;

            result.Reason = "일치 여부를 판단할 증거가 부족합니다.";
        }

        return result;
    }

    private static bool IsAvailable(
        DynamicEvidenceStatus status)
    {
        return status == DynamicEvidenceStatus.Available ||
               status == DynamicEvidenceStatus.Partial;
    }

    private static void Add(
        DynamicEvidenceCorrelationResult result,
        DynamicCorrelationKind kind,
        DynamicCorrelationStatus status,
        string reason)
    {
        result.Checks.Add(new DynamicCorrelationCheck
        {
            Kind = kind,
            Status = status,
            Reason = reason
        });
    }

    // 시간대가 포함된 시각을 UTC 기준으로 비교
    private static void CompareTime(
        DynamicEvidenceInfo first,
        DynamicEvidenceInfo second,
        TimeSpan tolerance,
        DynamicEvidenceCorrelationResult result)
    {
        if (!first.TimestampUtc.HasValue ||
            !second.TimestampUtc.HasValue)
        {
            Add(result,
                DynamicCorrelationKind.Timestamp,
                DynamicCorrelationStatus.InsufficientEvidence,
                "비교할 실행 시각이 부족합니다.");

            return;
        }

        TimeSpan difference =
            (first.TimestampUtc.Value.ToUniversalTime() -
             second.TimestampUtc.Value.ToUniversalTime()).Duration();

        Add(result,
            DynamicCorrelationKind.Timestamp,
            difference <= tolerance
                ? DynamicCorrelationStatus.Match
                : DynamicCorrelationStatus.Mismatch,
            $"시각 차이: {difference.TotalSeconds:F3}초");
    }

    private static void CompareText(
        DynamicCorrelationKind kind,
        string? first,
        string? second,
        StringComparison comparison,
        DynamicEvidenceCorrelationResult result)
    {
        if (string.IsNullOrWhiteSpace(first) ||
            string.IsNullOrWhiteSpace(second))
        {
            Add(result, kind,
                DynamicCorrelationStatus.InsufficientEvidence,
                "비교 값이 부족합니다.");

            return;
        }

        bool matched = string.Equals(
            first, second, comparison);

        Add(result, kind,
            matched
                ? DynamicCorrelationStatus.Match
                : DynamicCorrelationStatus.Mismatch,
            matched
                ? "증거 값이 일치합니다."
                : "증거 값이 서로 다릅니다.");
    }

    // 파일을 열지 않고 경로 문자열만 정규화
    private static void ComparePath(
        DynamicCorrelationKind kind,
        string? first,
        string? second,
        DynamicEvidenceCorrelationResult result)
    {
        if (string.IsNullOrWhiteSpace(first) ||
            string.IsNullOrWhiteSpace(second))
        {
            Add(result, kind,
                DynamicCorrelationStatus.InsufficientEvidence,
                "비교할 경로가 부족합니다.");

            return;
        }

        string? firstPath = NormalizePath(first);
        string? secondPath = NormalizePath(second);

        if (firstPath is null || secondPath is null)
        {
            Add(result, kind,
                DynamicCorrelationStatus.InvalidEvidence,
                "지원하지 않거나 유효하지 않은 경로입니다.");

            return;
        }

        CompareText(kind,
            firstPath,
            secondPath,
            StringComparison.OrdinalIgnoreCase,
            result);
    }

    private static string? NormalizePath(string value)
    {
        try
        {
            string path = value.Replace('/', '\\');

            // 로컬 드라이브 형식의 절대 경로만 지원
            if (path.Length < 3 ||
                !char.IsAsciiLetter(path[0]) ||
                path[1] != ':' ||
                path[2] != '\\' ||
                path.IndexOf(':', 2) >= 0 ||
                path.IndexOfAny(
                    new[] { '*', '?', '"', '<', '>', '|',
                            '[', ']', '%' }) >= 0 ||
                path.Any(char.IsControl))
            {
                return null;
            }

            // 모호한 상대 구성 요소를 허용하지 않음
            string[] parts = path.Substring(3)
                .Split('\\', StringSplitOptions.RemoveEmptyEntries);

            if (parts.Any(part =>
                part == "." ||
                part == ".." ||
                part.EndsWith('.') ||
                part.EndsWith(' ')))
            {
                return null;
            }

            return Path.TrimEndingDirectorySeparator(
                Path.GetFullPath(path));
        }
        catch
        {
            return null;
        }
    }

    // MSI ProductCode는 GUID 값으로 비교
    private static void CompareGuidText(
        DynamicCorrelationKind kind,
        string? first,
        string? second,
        DynamicEvidenceCorrelationResult result)
    {
        if (string.IsNullOrWhiteSpace(first) ||
            string.IsNullOrWhiteSpace(second))
        {
            Add(result, kind,
                DynamicCorrelationStatus.InsufficientEvidence,
                "GUID 증거가 부족합니다.");

            return;
        }

        if (!Guid.TryParse(first, out Guid firstGuid) ||
            !Guid.TryParse(second, out Guid secondGuid) ||
            firstGuid == Guid.Empty ||
            secondGuid == Guid.Empty)
        {
            Add(result, kind,
                DynamicCorrelationStatus.InvalidEvidence,
                "GUID 형식이 유효하지 않습니다.");

            return;
        }

        Add(result, kind,
            firstGuid == secondGuid
                ? DynamicCorrelationStatus.Match
                : DynamicCorrelationStatus.Mismatch,
            "GUID 값 비교 결과입니다.");
    }

    // 계정 SID가 존재하면 이름보다 우선하여 비교
    private static void CompareUser(
        DynamicEvidenceInfo first,
        DynamicEvidenceInfo second,
        DynamicEvidenceCorrelationResult result)
    {
        if (!string.IsNullOrWhiteSpace(first.ExecutionUserSid) &&
            !string.IsNullOrWhiteSpace(second.ExecutionUserSid))
        {
            try
            {
                var firstSid =
                    new System.Security.Principal.SecurityIdentifier(
                        first.ExecutionUserSid);

                var secondSid =
                    new System.Security.Principal.SecurityIdentifier(
                        second.ExecutionUserSid);

                CompareText(
                    DynamicCorrelationKind.ExecutionUser,
                    firstSid.Value,
                    secondSid.Value,
                    StringComparison.Ordinal,
                    result);
            }
            catch (ArgumentException)
            {
                Add(result,
                    DynamicCorrelationKind.ExecutionUser,
                    DynamicCorrelationStatus.InvalidEvidence,
                    "계정 SID 형식이 유효하지 않습니다.");
            }

            return;
        }

        CompareText(
            DynamicCorrelationKind.ExecutionUser,
            first.ExecutionUser,
            second.ExecutionUser,
            StringComparison.OrdinalIgnoreCase,
            result);

        result.Limitations.Add(
            "SID가 부족하여 계정 이름을 기준으로 비교했습니다.");
    }

    // 프로세스 GUID 및 부모 프로세스 GUID 비교
    private static void CompareProcess(
        DynamicEvidenceInfo first,
        DynamicEvidenceInfo second,
        DynamicEvidenceCorrelationResult result)
    {
        CompareProcessGuid(
            DynamicCorrelationKind.ProcessGuid,
            first.ProcessGuid,
            second.ProcessGuid,
            result);

        CompareProcessGuid(
            DynamicCorrelationKind.ParentProcessGuid,
            first.ParentProcessGuid,
            second.ParentProcessGuid,
            result);

        result.Limitations.Add(
            "GUID 값 비교는 부모-자식 실행 관계의 확정 검증과 구분됩니다.");
    }

    private static void CompareProcessGuid(
        DynamicCorrelationKind kind,
        Guid? first,
        Guid? second,
        DynamicEvidenceCorrelationResult result)
    {
        if (!first.HasValue || !second.HasValue)
        {
            Add(result, kind,
                DynamicCorrelationStatus.InsufficientEvidence,
                "프로세스 GUID 증거가 부족합니다.");

            return;
        }

        if (first.Value == Guid.Empty ||
            second.Value == Guid.Empty)
        {
            Add(result, kind,
                DynamicCorrelationStatus.InvalidEvidence,
                "빈 프로세스 GUID는 사용할 수 없습니다.");

            return;
        }

        Add(result, kind,
            first.Value == second.Value
                ? DynamicCorrelationStatus.Match
                : DynamicCorrelationStatus.Mismatch,
            "프로세스 GUID 값 비교 결과입니다.");
    }
}
