using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace MSIRiskAnalyzer;

// 개별 MSI 패키지의 읽기 전용 통합 분석기
public static class MsiPackageAnalyzer
{
    public static MsiPackageAnalysisResult Analyze(
        string? msiPath,
        bool includeAclAnalysis = true)
    {
        var result = new MsiPackageAnalysisResult
        {
            RequestedPath = msiPath ?? "",
            AnalysisComputer = Environment.MachineName,
            AclAnalysisRequested = includeAclAnalysis
        };

        IntPtr database = IntPtr.Zero;

        try
        {
            AddLimitations(result);

            // 현재 분석 계정 정보 수집
            CaptureContext(result);

            // 입력 형식 확인
            if (string.IsNullOrWhiteSpace(msiPath) ||
                !string.Equals(
                    Path.GetExtension(msiPath),
                    ".msi",
                    StringComparison.OrdinalIgnoreCase))
            {
                result.Status =
                    MsiPackageAnalysisStatus.InvalidInput;

                result.Reason =
                    "유효한 MSI 파일 경로가 필요합니다.";

                return result;
            }

            // 기존 해시 분석기의 경로 검증 기능 재사용
            result.InitialHash =
                EvidenceFileHashAnalyzer.Analyze(
                    msiPath,
                    EvidenceFileKind.MsiPackage);

            if (!result.InitialHash.HashCollected)
            {
                result.Status = MapHashStatus(
                    result.InitialHash.Status);

                result.Reason = result.InitialHash.Reason;

                return result;
            }

            result.MsiPath = result.InitialHash.FilePath;

            // MSI 데이터베이스 읽기 전용 열기
            database =
                MsiDatabaseReader.OpenDatabase(result.MsiPath);

            result.DatabaseOpened = true;

            // 제품 식별 정보 수집
            CollectIdentity(database, result);

            // 상세 경로 해석에 필요한 Property 수집
            CollectTable(
                database,
                result.Properties,
                () => MsiPropertyAnalyzer.Read(database));

            // Directory 테이블 분석
            CollectTable(
                database,
                result.Directories,
                () => MsiDirectoryAnalyzer.Read(database));

            List<MsiDirectoryInfo>? directories =
                result.Directories.CollectionComplete
                    ? result.Directories.Records
                    : null;

            // Component 테이블 분석
            CollectTable(
                database,
                result.Components,
                () => MsiComponentAnalyzer.Read(
                    database,
                    directories));

            List<MsiComponentInfo>? components =
                result.Components.CollectionComplete
                    ? result.Components.Records
                    : null;

            // File 테이블 분석
            CollectTable(
                database,
                result.Files,
                () => MsiFileAnalyzer.Read(
                    database,
                    components));

            // CustomAction 테이블 분석
            CollectTable(
                database,
                result.CustomActions,
                () => CustomActionAnalyzer.Read(database));

            // 기존 위험 분석 모듈과 연결
            CollectActions(result, includeAclAnalysis);

            result.Status =
                MsiPackageAnalysisStatus.Partial;

            result.Reason =
                "패키지 관측 정보 수집을 완료했습니다.";
        }
        catch (UnauthorizedAccessException)
        {
            result.Status =
                MsiPackageAnalysisStatus.AccessRestricted;

            result.Reason =
                "MSI 분석에 필요한 접근 권한이 부족합니다.";
        }
        catch (System.Security.SecurityException)
        {
            result.Status =
                MsiPackageAnalysisStatus.AccessRestricted;

            result.Reason =
                "보안 정책에 의해 분석이 제한되었습니다.";
        }
        catch (Exception ex)
        {
            // 데이터베이스 열기 실패를 손상으로 단정하지 않음
            result.Status =
                MsiPackageAnalysisStatus.Failed;

            result.Reason =
                "MSI 분석 실패: " + ex.GetType().Name;
        }
        finally
        {
            // 분석 성공 여부와 관계없이 핸들 해제
            if (database != IntPtr.Zero)
            {
                MsiDatabaseReader.CloseDatabase(database);
            }

            // 초기 해시가 확보된 경우 최종 해시 수집
            if (result.InitialHash?.HashCollected == true &&
                !string.IsNullOrWhiteSpace(result.MsiPath))
            {
                CollectFinalHash(result);
            }

            FinalizeStatus(result);

            result.CompletedUtc = DateTimeOffset.UtcNow;
        }

        return result;
    }

    // 현재 분석 환경의 계정 및 권한 정보 수집
    private static void CaptureContext(
        MsiPackageAnalysisResult result)
    {
        try
        {
            using var identity =
                System.Security.Principal.WindowsIdentity
                    .GetCurrent();

            var principal =
                new System.Security.Principal.WindowsPrincipal(
                    identity);

            result.AnalysisUser = identity.Name;

            result.IsAdministrator =
                principal.IsInRole(
                    System.Security.Principal
                        .WindowsBuiltInRole.Administrator);
        }
        catch
        {
            result.Warnings.Add(
                "현재 분석 계정의 권한 정보를 확인하지 못했습니다.");
        }
    }

    // 제품 식별 정보 수집
    private static void CollectIdentity(
        IntPtr database,
        MsiPackageAnalysisResult result)
    {
        try
        {
            if (!MsiDatabaseReader.TableExists(
                database, "Property"))
            {
                result.IdentityStatus =
                    MsiPackageCollectionStatus.TableAbsent;

                result.Warnings.Add(
                    "Property 테이블이 존재하지 않습니다.");

                return;
            }

            result.ProductName =
                MsiDatabaseReader.ReadProperty(
                    database, "ProductName") ?? "";

            result.ProductVersion =
                MsiDatabaseReader.ReadProperty(
                    database, "ProductVersion") ?? "";

            result.ProductCode = ParseGuid(
                MsiDatabaseReader.ReadProperty(
                    database, "ProductCode"));

            result.UpgradeCode = ParseGuid(
                MsiDatabaseReader.ReadProperty(
                    database, "UpgradeCode"));

            bool complete =
                result.ProductCodeAvailable &&
                !string.IsNullOrWhiteSpace(result.ProductName) &&
                !string.IsNullOrWhiteSpace(result.ProductVersion);

            result.IdentityStatus = complete
                ? MsiPackageCollectionStatus.Available
                : MsiPackageCollectionStatus.Partial;

            if (!complete)
            {
                result.Warnings.Add(
                    "일부 필수 제품 식별 정보가 부족합니다.");
            }

            // UpgradeCode는 존재하지 않을 수 있으므로
            // 누락만으로 패키지 오류를 판정하지 않음
        }
        catch (UnauthorizedAccessException)
        {
            result.IdentityStatus =
                MsiPackageCollectionStatus.AccessRestricted;
        }
        catch (Exception ex)
        {
            result.IdentityStatus =
                MsiPackageCollectionStatus.Failed;

            result.Warnings.Add(
                "제품 식별 정보 수집 실패: " +
                ex.GetType().Name);
        }
    }

    // 유효한 GUID 관측값만 반환
    private static Guid? ParseGuid(string? value)
    {
        return Guid.TryParse(value, out Guid parsed) &&
            parsed != Guid.Empty
                ? parsed
                : null;
    }

    // 기존 테이블 분석기를 공통 방식으로 호출
    private static void CollectTable<T>(
        IntPtr database,
        MsiPackageTableResult<T> table,
        Func<List<T>> reader)
    {
        try
        {
            int status = MsiDatabaseReader.GetTableStatus(
                database,
                table.TableName);

            // 테이블 미존재와 조회 실패를 구분
            if (status == 2)
            {
                table.Status =
                    MsiPackageCollectionStatus.TableAbsent;

                table.Reason =
                    "MSI에 해당 테이블이 존재하지 않습니다.";

                return;
            }

            if (status != 0 && status != 1)
            {
                table.Status =
                    MsiPackageCollectionStatus.Failed;

                table.Reason =
                    "알 수 없는 MSI 테이블 상태입니다.";

                return;
            }

            List<T> records = reader();

            table.Records.AddRange(records);

            table.Status =
                MsiPackageCollectionStatus.Available;

            table.Reason =
                "테이블 레코드 수집을 완료했습니다.";
        }
        catch (UnauthorizedAccessException)
        {
            table.Status =
                MsiPackageCollectionStatus.AccessRestricted;

            table.Reason =
                "테이블 조회 권한이 부족합니다.";
        }
        catch (Exception ex)
        {
            table.Status =
                MsiPackageCollectionStatus.Failed;

            table.Reason =
                "테이블 분석 실패: " +
                ex.GetType().Name;
        }
    }

    // 개별 CustomAction 분석 결과 수집
    private static void CollectActions(
        MsiPackageAnalysisResult result,
        bool includeAclAnalysis)
    {
        if (!result.CustomActions.CollectionComplete)
        {
            result.ActionAnalysisStatus =
                result.CustomActions.Status;

            return;
        }

        if (result.CustomActions.Status ==
            MsiPackageCollectionStatus.TableAbsent)
        {
            result.ActionAnalysisStatus =
                MsiPackageCollectionStatus.TableAbsent;

            return;
        }

        foreach (CustomActionInfo action in
            result.CustomActions.Records)
        {
            var item = new MsiPackageActionResult
            {
                Action = action
            };

            result.ActionResults.Add(item);

            try
            {
                // 동일 MSI에서 수집한 참조 정보만 사용
                item.TargetAnalysis =
                    CustomActionPathAnalyzer.Analyze(
                        action,
                        result.Properties.CollectionComplete
                            ? result.Properties.Records
                            : null,
                        result.Directories.CollectionComplete
                            ? result.Directories.Records
                            : null,
                        result.Files.CollectionComplete
                            ? result.Files.Records
                            : null,
                        result.Components.CollectionComplete
                            ? result.Components.Records
                            : null);

                if (!includeAclAnalysis)
                {
                    // 기존 RiskAnalyzer도 ACL을 조회하므로
                    // ACL 제외 모드에서는 위험 분석을 수행하지 않음
                    item.Status =
                        MsiPackageCollectionStatus.Partial;

                    item.Reason =
                        "ACL 제외 설정으로 위험 분석을 생략했습니다.";

                    continue;
                }

                // 기존 위험 판정 및 상세 ACL 분석 재사용
                item.RiskAnalysis =
                    RiskAnalyzer.AnalyzeWithDetailedAcl(
                        result.MsiPath,
                        result.ProductName,
                        result.ProductVersion,
                        action,
                        item.TargetAnalysis);

                item.Status =
                    item.RiskAnalysis.AnalysisStatus ==
                        ActionAnalysisStatus.Analyzed
                    ? MsiPackageCollectionStatus.Available
                    : MsiPackageCollectionStatus.Partial;

                item.Reason =
                    "기존 위험 분석 결과를 연결했습니다.";
            }
            catch (UnauthorizedAccessException)
            {
                item.Status =
                    MsiPackageCollectionStatus.AccessRestricted;

                item.Reason =
                    "CustomAction 분석 권한이 부족합니다.";
            }
            catch (Exception ex)
            {
                item.Status =
                    MsiPackageCollectionStatus.Failed;

                item.Reason =
                    "CustomAction 분석 실패: " +
                    ex.GetType().Name;
            }
        }

        result.ActionAnalysisStatus =
            result.ActionResults.All(x =>
                x.Status ==
                    MsiPackageCollectionStatus.Available)
            ? MsiPackageCollectionStatus.Available
            : MsiPackageCollectionStatus.Partial;
    }

    // 해시 수집 실패 상태 변환
    private static MsiPackageAnalysisStatus MapHashStatus(
        EvidenceFileHashStatus status)
    {
        return status switch
        {
            EvidenceFileHashStatus.NotFound =>
                MsiPackageAnalysisStatus.NotFound,

            EvidenceFileHashStatus.AccessRestricted =>
                MsiPackageAnalysisStatus.AccessRestricted,

            EvidenceFileHashStatus.InvalidPath =>
                MsiPackageAnalysisStatus.InvalidInput,

            EvidenceFileHashStatus.UnsupportedPath =>
                MsiPackageAnalysisStatus.InvalidInput,

            EvidenceFileHashStatus.ChangedDuringRead =>
                MsiPackageAnalysisStatus.PackageChanged,

            EvidenceFileHashStatus.SizeLimitExceeded =>
                MsiPackageAnalysisStatus.InsufficientEvidence,

            EvidenceFileHashStatus.ReadUnavailable =>
                MsiPackageAnalysisStatus.InsufficientEvidence,

            _ => MsiPackageAnalysisStatus.Failed
        };
    }

    // 분석 종료 후 원본 패키지 해시 재수집
    private static void CollectFinalHash(
        MsiPackageAnalysisResult result)
    {
        try
        {
            result.FinalHash =
                EvidenceFileHashAnalyzer.Analyze(
                    result.MsiPath,
                    EvidenceFileKind.MsiPackage);

            if (result.FinalHash.HashCollected != true)
            {
                result.Warnings.Add(
                    "최종 패키지 해시를 확보하지 못했습니다.");
            }
        }
        catch (Exception ex)
        {
            result.Warnings.Add(
                "최종 해시 수집 실패: " +
                ex.GetType().Name);
        }
    }

    // 관측 범위와 증거 상태에 따른 최종 상태 결정
    private static void FinalizeStatus(
        MsiPackageAnalysisResult result)
    {
        if (result.PackageContentChanged ||
            result.FinalHash?.Status ==
                EvidenceFileHashStatus.ChangedDuringRead)
        {
            result.Status =
                MsiPackageAnalysisStatus.PackageChanged;

            result.Reason =
                "분석 중 패키지 변경 지표가 관측되었습니다.";

            return;
        }

        if (!result.DatabaseOpened ||
            result.Status == MsiPackageAnalysisStatus.Failed ||
            result.Status ==
                MsiPackageAnalysisStatus.AccessRestricted)
        {
            return;
        }

        if (!result.PackageHashesMatched)
        {
            result.Status =
                MsiPackageAnalysisStatus.InsufficientEvidence;

            result.Reason =
                "분석 전후 패키지 해시 일치를 확인하지 못했습니다.";

            return;
        }

        bool actionsComplete =
            result.ActionAnalysisStatus ==
                MsiPackageCollectionStatus.Available ||
            result.ActionAnalysisStatus ==
                MsiPackageCollectionStatus.TableAbsent;

        bool complete =
            result.IdentityStatus ==
                MsiPackageCollectionStatus.Available &&
            result.StructureCollectionComplete &&
            result.Properties.CollectionComplete &&
            actionsComplete;

        result.Status = complete
            ? MsiPackageAnalysisStatus.Completed
            : MsiPackageAnalysisStatus.Partial;

        result.Reason = complete
            ? "요청된 패키지 관측 정보 수집을 완료했습니다."
            : "일부 패키지 분석 정보가 부족하거나 제한되었습니다.";
    }

    // 분석 결과의 검증 범위 명시
    private static void AddLimitations(
        MsiPackageAnalysisResult result)
    {
        result.Limitations.Add(
            "MSI 설치, 복구 및 CustomAction을 실행하지 않습니다.");

        result.Limitations.Add(
            "정적 테이블 분석은 실제 설치 경로를 보장하지 않습니다.");

        result.Limitations.Add(
            "ProductCode 및 UpgradeCode는 관측된 식별 지표입니다.");

        result.Limitations.Add(
            "해시 일치만으로 패키지의 출처와 진위를 보증하지 않습니다.");

        result.Limitations.Add(
            "분석 전후 해시 일치만으로 분석 도중의 모든 변경을 배제할 수 없습니다.");

        result.Limitations.Add(
            "ACL 관측 결과는 현재 분석 환경과 계정에 의존합니다.");

        result.Limitations.Add(
            "위험 지표 개수만으로 패키지의 전체 위험 등급을 결정하지 않습니다.");

        result.Limitations.Add(
            "기존 위험 판정 및 권한상승 검증 상태를 변경하지 않습니다.");

        result.Limitations.Add(
            "실제 SYSTEM 실행 및 비인가 권한상승을 검증하지 않습니다.");

        result.Limitations.Add(
            "CustomAction 원본 정보에 민감한 문자열이 포함될 수 있습니다.");
    }
}
