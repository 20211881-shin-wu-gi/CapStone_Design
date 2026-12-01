namespace MSIRiskAnalyzer;

// 기존 해시 및 로그 분석기를 연결하는 통합 엔진
public static class MsiExecutionComparisonEngine
{
    public static MsiExecutionComparisonResult Analyze(
        string? msiPath,
        string? installLogPath,
        string? repairLogPath)
    {
        var result =
            new MsiExecutionComparisonResult
            {
                MsiPath = msiPath ?? ""
            };

        AddLimitations(result);

        try
        {
            // 필수 입력값 확인
            if (string.IsNullOrWhiteSpace(msiPath) ||
                string.IsNullOrWhiteSpace(installLogPath) ||
                string.IsNullOrWhiteSpace(repairLogPath))
            {
                return Finish(
                    result,
                    MsiExecutionComparisonStatus.InvalidInput,
                    "MSI 및 설치·복구 로그 경로가 필요합니다.");
            }

            if (!string.Equals(
                    Path.GetExtension(msiPath),
                    ".msi",
                    StringComparison.OrdinalIgnoreCase))
            {
                return Finish(
                    result,
                    MsiExecutionComparisonStatus.InvalidInput,
                    "MSI 확장자를 가진 패키지 경로가 필요합니다.");
            }

            // 동일 경로를 서로 다른 증거로 사용하는 경우 제한
            if (SamePath(msiPath, installLogPath) ||
                SamePath(msiPath, repairLogPath) ||
                SamePath(installLogPath, repairLogPath))
            {
                return Finish(
                    result,
                    MsiExecutionComparisonStatus.InvalidInput,
                    "패키지와 로그는 서로 다른 경로여야 합니다.");
            }

            // 분석 시작 시 패키지 해시 수집
            result.InitialPackageHash =
                EvidenceFileHashAnalyzer.Analyze(
                    msiPath,
                    EvidenceFileKind.MsiPackage);

            if (!result.InitialPackageHash.HashCollected)
            {
                return Finish(
                    result,
                    MapHashStatus(
                        result.InitialPackageHash.Status),
                    "MSI 패키지의 초기 해시를 수집하지 못했습니다.");
            }

            result.MsiPath =
                result.InitialPackageHash.FilePath;

            // 설치 및 복구 로그를 독립적으로 분석
            result.InstallLog =
                MsiExecutionLogAnalyzer.Analyze(
                    installLogPath,
                    MsiExecutionOperation.Install);

            result.RepairLog =
                MsiExecutionLogAnalyzer.Analyze(
                    repairLogPath,
                    MsiExecutionOperation.Repair);

            // 분석 종료 시 패키지 해시 재수집
            result.FinalPackageHash =
                EvidenceFileHashAnalyzer.Analyze(
                    result.MsiPath,
                    EvidenceFileKind.MsiPackage);

            if (result.PackageContentChanged)
            {
                return Finish(
                    result,
                    MsiExecutionComparisonStatus.PackageChanged,
                    "분석 전후 MSI 패키지 내용이 변경되었습니다.");
            }

            if (!result.PackageHashesMatched)
            {
                return Finish(
                    result,
                    MapHashStatus(
                        result.FinalPackageHash.Status),
                    "분석 종료 시 패키지 내용 일관성을 확인하지 못했습니다.");
            }

            // 패키지 파일을 로그로 잘못 지정한 경우 제한
            if (SameHash(
                    result.InitialPackageHash.Sha256,
                    result.InstallLog.Session.MsiLogSha256) ||
                SameHash(
                    result.InitialPackageHash.Sha256,
                    result.RepairLog.Session.MsiLogSha256))
            {
                return Finish(
                    result,
                    MsiExecutionComparisonStatus.InvalidInput,
                    "패키지와 로그의 내용이 동일합니다.");
            }

            // 기존 증거 비교 모듈 재사용
            result.EvidenceComparison =
                MsiExecutionEvidenceComparer.Compare(
                    result.InstallLog,
                    result.RepairLog);

            var comparison =
                result.EvidenceComparison;

            result.Warnings.AddRange(
                comparison.Warnings);

            if (!result.LogProductCodesMatched)
            {
                result.Warnings.Add(
                    "두 로그의 제품 식별 정보 일치를 확인하지 못했습니다.");
            }

            result.Warnings.Add(
                "현재 MSI 파일과 과거 로그의 직접적인 실행 관계는 확인되지 않았습니다.");

            result.Warnings.Add(
                "설치 및 복구 역할은 사용자가 지정한 비교 역할입니다.");

            // 로그 접근 제한 상태를 별도로 유지
            if (result.InstallLog.Session.MsiLogStatus ==
                    MsiSessionEvidenceStatus.AccessRestricted ||
                result.RepairLog.Session.MsiLogStatus ==
                    MsiSessionEvidenceStatus.AccessRestricted)
            {
                return Finish(
                    result,
                    MsiExecutionComparisonStatus.AccessRestricted,
                    "설치 또는 복구 로그에 접근할 수 없습니다.");
            }

            if (comparison.Status ==
                MsiExecutionEvidenceComparisonSummary.InvalidInput)
            {
                return Finish(
                    result,
                    MsiExecutionComparisonStatus.InvalidInput,
                    comparison.Reason);
            }

            if (comparison.Status ==
                MsiExecutionEvidenceComparisonSummary
                    .InsufficientEvidence)
            {
                return Finish(
                    result,
                    MsiExecutionComparisonStatus
                        .InsufficientEvidence,
                    comparison.Reason);
            }

            if (!result.ObservationComparisonPerformed)
            {
                return Finish(
                    result,
                    MsiExecutionComparisonStatus
                        .InsufficientEvidence,
                    "비교 가능한 관측 지표가 없습니다.");
            }

            // 제품 코드 관측이 부족하거나 일부 항목을 비교할 수 없음
            if (!result.LogProductCodesMatched ||
                comparison.UnavailableCount > 0)
            {
                return Finish(
                    result,
                    MsiExecutionComparisonStatus.Partial,
                    "관측 비교를 수행했지만 일부 식별 정보 또는 증거가 부족합니다.");
            }

            // 비교 상태는 실제 실행 검증 상태와 독립적으로 관리
            if (comparison.DifferenceCount > 0)
            {
                return Finish(
                    result,
                    MsiExecutionComparisonStatus
                        .DifferencesObserved,
                    "설치 및 복구 로그에서 관측 지표의 차이를 발견했습니다.");
            }

            return Finish(
                result,
                MsiExecutionComparisonStatus
                    .ObservationsMatched,
                "비교 가능한 설치 및 복구 로그 관측 지표가 일치합니다.");
        }
        catch (UnauthorizedAccessException)
        {
            return Finish(
                result,
                MsiExecutionComparisonStatus.AccessRestricted,
                "분석 대상 증거에 접근할 수 없습니다.");
        }
        catch (System.Security.SecurityException)
        {
            return Finish(
                result,
                MsiExecutionComparisonStatus.AccessRestricted,
                "보안 정책으로 증거 접근이 제한되었습니다.");
        }
        catch (ArgumentException)
        {
            return Finish(
                result,
                MsiExecutionComparisonStatus.InvalidInput,
                "입력 경로 또는 인수가 올바르지 않습니다.");
        }
        catch (Exception ex)
        {
            return Finish(
                result,
                MsiExecutionComparisonStatus.Failed,
                $"통합 비교 분석 실패: {ex.GetType().Name}");
        }
    }

    // 경로 문자열 비교는 파일 객체의 동일성을 증명하지 않음
    private static bool SamePath(
        string first,
        string second)
    {
        return string.Equals(
            first.Trim(),
            second.Trim(),
            StringComparison.OrdinalIgnoreCase);
    }

    private static bool SameHash(
        string first,
        string second)
    {
        return first.Length == 64 &&
               second.Length == 64 &&
               string.Equals(
                   first,
                   second,
                   StringComparison.OrdinalIgnoreCase);
    }

    // 해시 수집 상태를 통합 비교 상태로 변환
    private static MsiExecutionComparisonStatus MapHashStatus(
        EvidenceFileHashStatus status)
    {
        return status switch
        {
            EvidenceFileHashStatus.AccessRestricted =>
                MsiExecutionComparisonStatus.AccessRestricted,

            EvidenceFileHashStatus.InvalidPath =>
                MsiExecutionComparisonStatus.InvalidInput,

            EvidenceFileHashStatus.UnsupportedPath =>
                MsiExecutionComparisonStatus.InvalidInput,

            EvidenceFileHashStatus.NotFound =>
                MsiExecutionComparisonStatus.InsufficientEvidence,

            EvidenceFileHashStatus.SizeLimitExceeded =>
                MsiExecutionComparisonStatus.InsufficientEvidence,

            EvidenceFileHashStatus.ChangedDuringRead =>
                MsiExecutionComparisonStatus.InsufficientEvidence,

            EvidenceFileHashStatus.ReadUnavailable =>
                MsiExecutionComparisonStatus.InsufficientEvidence,

            _ => MsiExecutionComparisonStatus.Failed
        };
    }

    private static MsiExecutionComparisonResult Finish(
        MsiExecutionComparisonResult result,
        MsiExecutionComparisonStatus status,
        string reason)
    {
        result.Status = status;
        result.Reason = reason;
        result.CompletedUtc = DateTimeOffset.UtcNow;

        return result;
    }

    private static void AddLimitations(
        MsiExecutionComparisonResult result)
    {
        result.Limitations.AddRange(
            new[]
            {
                "설치 및 복구 로그의 관측 지표를 비교하는 읽기 전용 분석입니다.",

                "현재 패키지의 해시 일치는 과거 실행 패키지의 동일성을 증명하지 않습니다.",

                "MSI 확장자와 해시 수집만으로 유효한 MSI 데이터베이스임을 확정하지 않습니다.",

                "로그의 ProductCode 일치는 동일 패키지 내용의 충분한 증거가 아닙니다.",

                "사용자가 지정한 실행 역할은 독립적인 실행 유형 검증 결과가 아닙니다.",

                "로그의 미관측 상태는 실제 미실행을 증명하지 않습니다.",

                "실행 계정, 시간 범위 및 Sysmon 프로세스 관계는 별도의 증거가 필요합니다.",

                "파일 경로 및 해시 비교만으로 파일 객체의 동일성을 확정하지 않습니다.",

                "분석 전후 해시 일치만으로 분석 도중의 모든 변경을 배제할 수 없습니다.",

                "증거의 진위 및 비인가 권한상승을 확정하지 않습니다.",

                "기존 위험 판정 및 검증 상태를 변경하지 않습니다."
            });
    }
}
