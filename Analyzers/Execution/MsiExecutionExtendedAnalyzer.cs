namespace MSIRiskAnalyzer;

// 기존 설치·복구 비교 엔진의 추가 증거 분석
public static class MsiExecutionExtendedAnalyzer
{
    private const int MaxSysmonEvents = 10000;

    public static MsiExecutionExtendedResult Analyze(
        string? msiPath,
        string? installLogPath,
        string? repairLogPath,
        MsiExecutionObservationWindow? installWindow = null,
        MsiExecutionObservationWindow? repairWindow = null)
    {
        var result = new MsiExecutionExtendedResult
        {
            Comparison =
                MsiExecutionComparisonEngine.Analyze(
                    msiPath,
                    installLogPath,
                    repairLogPath)
        };

        AddLimitations(result);

        // 기존 비교 엔진이 수집한 패키지 해시를 재사용
        AnalyzeIdentity(result);

        // 제품 식별 충돌이 있는 경우 추가 비교 제한
        if (result.IdentityStatus ==
                MsiExecutionIdentityStatus.ProductCodeConflict ||
            result.IdentityStatus ==
                MsiExecutionIdentityStatus.PackageContentChanged ||
            result.Comparison.Status ==
                MsiExecutionComparisonStatus.InvalidInput)
        {
            result.Warnings.Add(
                "입력 또는 제품 식별 충돌로 추가 Sysmon 비교를 수행하지 않습니다.");

            return result;
        }

        // Sysmon 조회는 사용자가 시간 범위를 지정한 경우만 수행
        if (installWindow is null &&
            repairWindow is null)
        {
            result.Warnings.Add(
                "Sysmon 조회 시간 범위가 지정되지 않았습니다.");

            return result;
        }

        if (!AreWindowsValid(
                installWindow,
                repairWindow))
        {
            result.Warnings.Add(
                "조회 시간 범위가 잘못되었거나 서로 겹칩니다.");

            return result;
        }

        result.ObservationWindowsValid = true;

        // 두 시간 범위의 관측 결과를 독립적으로 수집
        result.InstallSysmon =
            CollectObservation(installWindow!, msiPath, installLogPath);

        result.RepairSysmon =
            CollectObservation(repairWindow!, msiPath, repairLogPath);

        CompareSysmon(result);

        return result;
    }

    // 시간 범위의 유효성 및 중복 여부 확인
    public static bool AreWindowsValid(
        MsiExecutionObservationWindow? install,
        MsiExecutionObservationWindow? repair)
    {
        return install is not null &&
               repair is not null &&
               install.IsValid &&
               repair.IsValid &&
               (
                   install.EndUtc < repair.StartUtc ||
                   repair.EndUtc < install.StartUtc
               );
    }

    // 현재 MSI 내부 ProductCode와 로그의 제품 코드 비교
    private static void AnalyzeIdentity(
        MsiExecutionExtendedResult result)
    {
        var comparison = result.Comparison;

        if (!comparison.PackageHashesMatched)
        {
            result.IdentityStatus =
                comparison.Status ==
                    MsiExecutionComparisonStatus.AccessRestricted
                ? MsiExecutionIdentityStatus.AccessRestricted
                : MsiExecutionIdentityStatus.InsufficientEvidence;

            result.IdentityReason =
                "패키지 내용 일관성을 확인하지 못했습니다.";

            return;
        }

        try
        {
            result.IdentityInitialHash =
                EvidenceFileHashAnalyzer.Analyze(
                    comparison.MsiPath,
                    EvidenceFileKind.MsiPackage);

            if (!result.IdentityInitialHash.HashCollected)
            {
                SetIdentityHashFailure(
                    result,
                    result.IdentityInitialHash.Status);

                return;
            }

            // 기존 통합 분석 이후 파일 변경 여부 확인
            if (!SameHash(
                    comparison.InitialPackageHash!.Sha256,
                    result.IdentityInitialHash.Sha256))
            {
                SetPackageChanged(result);
                return;
            }

            // 기존 읽기 전용 MSI 식별 모듈 재사용
            string productCode =
                MsiIdentityReader.GetProductCode(
                    comparison.MsiPath);

            result.IdentityFinalHash =
                EvidenceFileHashAnalyzer.Analyze(
                    comparison.MsiPath,
                    EvidenceFileKind.MsiPackage);

            if (!result.IdentityFinalHash.HashCollected)
            {
                SetIdentityHashFailure(
                    result,
                    result.IdentityFinalHash.Status);

                return;
            }

            if (!SameHash(
                    result.IdentityInitialHash.Sha256,
                    result.IdentityFinalHash.Sha256))
            {
                SetPackageChanged(result);
                return;
            }

            if (!Guid.TryParse(
                    productCode,
                    out Guid currentCode) ||
                currentCode == Guid.Empty)
            {
                result.IdentityStatus =
                    MsiExecutionIdentityStatus
                        .InsufficientEvidence;

                result.IdentityReason =
                    "현재 MSI의 유효한 ProductCode를 확인하지 못했습니다.";

                return;
            }

            result.CurrentPackageProductCode = currentCode;

            Guid? installCode =
                comparison.InstallLog?.Session.ProductCode;

            Guid? repairCode =
                comparison.RepairLog?.Session.ProductCode;

            // 확보한 제품 코드 중 하나라도 충돌하면 별도 표시
            if ((installCode.HasValue &&
                 installCode.Value != currentCode) ||
                (repairCode.HasValue &&
                 repairCode.Value != currentCode))
            {
                result.IdentityStatus =
                    MsiExecutionIdentityStatus
                        .ProductCodeConflict;

                result.IdentityReason =
                    "현재 MSI와 로그의 ProductCode가 일치하지 않습니다.";

                return;
            }

            if (!installCode.HasValue ||
                !repairCode.HasValue)
            {
                result.IdentityStatus =
                    MsiExecutionIdentityStatus
                        .InsufficientEvidence;

                result.IdentityReason =
                    "한쪽 이상의 로그에서 ProductCode를 확보하지 못했습니다.";

                return;
            }

            result.IdentityStatus =
                MsiExecutionIdentityStatus
                    .ProductCodesMatched;

            result.IdentityReason =
                "현재 MSI 및 두 로그의 ProductCode 관측값이 일치합니다.";
        }
        catch (Exception ex) when (
            ex is UnauthorizedAccessException ||
            ex is System.Security.SecurityException ||
            ex.HResult == unchecked((int)0x80070005))
        {
            result.IdentityStatus =
                MsiExecutionIdentityStatus.AccessRestricted;

            result.IdentityReason =
                "MSI 제품 식별 정보에 접근할 수 없습니다.";
        }
        catch (Exception ex)
        {
            result.IdentityStatus =
                MsiExecutionIdentityStatus.Failed;

            result.IdentityReason =
                $"MSI 제품 식별 실패: {ex.GetType().Name}";
        }
    }

    // 지정 시간 범위의 프로세스 생성 이벤트만 수집
    private static MsiExecutionSysmonObservation
        CollectObservation(MsiExecutionObservationWindow window, string? msiPath, string? msiLogPath)
    {
        var result = new MsiExecutionSysmonObservation
        {
            Window = window
        };

        try
        {
            var options = new SysmonCollectionOptions
            {
                StartTimeUtc = window.StartUtc,
                EndTimeUtc = window.EndUtc,
                MaxEvents = MaxSysmonEvents
            };

            options.EventIds.Clear();
            options.EventIds.Add(1);
            options.EventIds.Add(7);

            var collection =
                SysmonEventCollector.Collect(options);

            result.CollectionStatus = collection.Status;
            result.Reason = collection.Reason;

            result.CollectedEventCount =
                collection.CollectedEventCount;

            result.CollectionLimitReached =
                collection.LimitReached;

            result.QueryExhausted =
                collection.QueryExhausted;

            result.Limitations.AddRange(
                collection.Limitations);

            if (collection.Status !=
                    SysmonCollectionStatus.Completed &&
                collection.Status !=
                    SysmonCollectionStatus.Partial)
            {
                return result;
            }

            var analysis =
                SysmonStructuredAnalyzer.Analyze(
                    collection);

            result.Limitations.AddRange(
                analysis.Limitations);

            var accounts = new HashSet<string>(
                StringComparer.OrdinalIgnoreCase);

            foreach (var item in analysis.Events)
            {
                if (item.Event.EventId != 1)
                    continue;

                bool isMsi =
                    item.IsMsiProcessCandidate;

                bool isDescendant =
                    item.IsMsiDescendantCandidate;

                if (!isMsi && !isDescendant)
                    continue;

                bool isSystem =
                    item.AccountKind ==
                        SysmonAccountKind.System;

                // 두 분류에 동시에 해당해도 전체 개수는 한 번만 증가
                result.MsiRelatedProcessCount++;

                if (isSystem)
                    result.SystemMsiRelatedProcessCount++;

                if (isMsi)
                {
                    result.MsiProcessCount++;

                    if (isSystem)
                        result.SystemMsiProcessCount++;
                }

                if (isDescendant)
                {
                    result.MsiDescendantCount++;

                    if (isSystem)
                        result.SystemMsiDescendantCount++;
                }

                if (item.ParentLinkStatus ==
                    SysmonProcessLinkStatus.Linked)
                {
                    result.LinkedParentCount++;
                }

                if (!string.IsNullOrWhiteSpace(
                        item.Event.User))
                {
                    accounts.Add(item.Event.User);
                }
            }

            result.ObservedAccounts.AddRange(
                accounts.OrderBy(
                    x => x,
                    StringComparer.OrdinalIgnoreCase));
            // MSI Binary DLL의 런타임 증거 연결
            CollectBinaryRuntimeEvidence(
                msiPath,
                msiLogPath,
                collection,
                result);

            return result;
        }
        catch (Exception ex) when (
            ex is UnauthorizedAccessException ||
            ex is System.Security.SecurityException ||
            ex.HResult == unchecked((int)0x80070005))
        {
            result.CollectionStatus =
                SysmonCollectionStatus.AccessRestricted;

            result.Reason =
                "Sysmon 이벤트 로그 접근이 제한되었습니다.";
        }
        catch (Exception ex)
        {
            result.CollectionStatus =
                SysmonCollectionStatus.Failed;

            result.Reason =
                $"Sysmon 관측 분석 실패: {ex.GetType().Name}";
        }

        return result;
    }

    // 조회 범위별 관측 개수 비교

    // MSI Binary DLL과 Sysmon 런타임 이벤트 연결
    private static void CollectBinaryRuntimeEvidence(
        string? msiPath,
        string? msiLogPath,
        SysmonCollectionResult collection,
        MsiExecutionSysmonObservation observation)
    {
        if (string.IsNullOrWhiteSpace(msiPath) ||
            !System.IO.File.Exists(msiPath))
        {
            observation.Limitations.Add(
                "MSI Binary 런타임 분석에 필요한 패키지 경로가 없습니다.");
            return;
        }

        System.IntPtr database = System.IntPtr.Zero;

        try
        {
            // MSI 데이터베이스를 읽기 전용으로 열기
            database = MsiDatabaseReader.OpenDatabase(msiPath);

            // Binary 정적 분석 결과가 연결된 CustomAction 수집
            var actions = CustomActionAnalyzer.Read(database);

            int analyzedCount = 0;

            // 해당 설치 또는 복구 작업의 MSI 로그 읽기
            string msiLogContent =
                !string.IsNullOrWhiteSpace(msiLogPath) &&
                System.IO.File.Exists(msiLogPath)
                    ? System.IO.File.ReadAllText(msiLogPath)
                    : "";

            // 설치 및 복구 로그에 대응하는 독립 JSON 증거 경로
            string runtimeEvidencePath = "";

            if (!string.IsNullOrWhiteSpace(msiLogPath))
            {
                string logName =
                    System.IO.Path.GetFileName(msiLogPath);

                string? evidenceFileName = null;

                if (logName.StartsWith(
                        "system-install-",
                        StringComparison.OrdinalIgnoreCase))
                {
                    evidenceFileName =
                        "system-install-evidence.json";
                }
                else if (logName.StartsWith(
                             "system-repair-",
                             StringComparison.OrdinalIgnoreCase))
                {
                    evidenceFileName =
                        "system-repair-evidence.json";
                }

                if (evidenceFileName != null)
                {
                    runtimeEvidencePath =
                        System.IO.Path.Combine(
                            System.IO.Path.GetDirectoryName(msiLogPath) ?? "",
                            evidenceFileName);
                }
            }

            string runtimeEvidenceJson =
                !string.IsNullOrWhiteSpace(runtimeEvidencePath) &&
                System.IO.File.Exists(runtimeEvidencePath)
                    ? System.IO.File.ReadAllText(runtimeEvidencePath)
                    : "";
            foreach (CustomActionInfo action in actions)
            {
                MsiBinaryReferenceResult? binary =
                    action.BinaryReference;

                // 기존 MSI Binary DLL CustomAction 분석 유지
                if (binary != null && binary.BaseType == 1)
                {
                    MsiBinaryRuntimeEvidenceResult runtime =
                        MsiBinaryRuntimeEvidenceAnalyzer.Analyze(
                            binary,
                            collection);

                    observation.BinaryRuntimeEvidence.Add(runtime);

                    MsiBinaryRuntimeCompleteResult complete =
                        MsiBinaryRuntimeCompleteEvidenceAnalyzer.Analyze(
                            binary,
                            collection,
                            msiLogContent,
                            runtimeEvidenceJson);

                    observation.BinaryRuntimeCompleteEvidence.Add(complete);

                    analyzedCount++;
                    continue;
                }

                // PowerShell을 실행하는 EXE CustomAction만 추가 검토
                if ((action.Type & 0x3F) != 34 ||
                    string.IsNullOrWhiteSpace(action.Target) ||
                    !action.Target.Contains(
                        "powershell",
                        StringComparison.OrdinalIgnoreCase) ||
                    !action.Target.Contains(
                        ".ps1",
                        StringComparison.OrdinalIgnoreCase) ||
                    !action.Target.Contains(
                        "-DllPath",
                        StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                // JSON에서 실제 실행된 DLL의 경로와 해시 확인
                try
                {
                    using var document =
                        System.Text.Json.JsonDocument.Parse(
                            runtimeEvidenceJson);

                    var root = document.RootElement;

                    if (!root.TryGetProperty(
                            "AssemblyPath",
                            out var pathValue) ||
                        !root.TryGetProperty(
                            "AssemblySha256",
                            out var hashValue) ||
                        pathValue.ValueKind !=
                            System.Text.Json.JsonValueKind.String ||
                        hashValue.ValueKind !=
                            System.Text.Json.JsonValueKind.String)
                    {
                        continue;
                    }

                    string assemblyPath =
                        pathValue.GetString() ?? "";

                    string assemblyHash =
                        hashValue.GetString() ?? "";

                    if (!System.IO.Path.IsPathFullyQualified(
                            assemblyPath) ||
                        !System.Text.RegularExpressions.Regex.IsMatch(
                            assemblyHash,
                            @"\A[A-Fa-f0-9]{64}\z"))
                    {
                        continue;
                    }

                    // MSI 로그에 DLL 배치 경로가 실제로 기록되었는지 확인
                    if (!msiLogContent.Contains(
                            assemblyPath,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    // 외부 DLL을 기존 통합 검증기에 연결하기 위한 참조 구성
                    var externalBinary =
                        new MsiBinaryReferenceResult
                        {
                            ActionName = action.Action,
                            BinaryName =
                                System.IO.Path.GetFileName(assemblyPath),
                            BaseType = 1,
                            Status =
                                MsiBinaryReferenceStatus.ReferenceFound,
                            ContentStatus =
                                MsiBinaryContentStatus.PeDll,
                            ContentAnalyzed = true,
                            IsPeImage = true,
                            IsDllImage = true,
                            ContentSha256 = assemblyHash
                        };

                    // 기존 Sysmon 및 통합 검증 로직 재사용
                    MsiBinaryRuntimeCompleteResult externalComplete =
                        MsiBinaryRuntimeCompleteEvidenceAnalyzer.Analyze(
                            externalBinary,
                            collection,
                            msiLogContent,
                            runtimeEvidenceJson);

                    if (externalComplete.RuntimeResult != null)
                    {
                        observation.BinaryRuntimeEvidence.Add(
                            externalComplete.RuntimeResult);
                    }

                    observation.BinaryRuntimeCompleteEvidence.Add(
                        externalComplete);

                    analyzedCount++;
                }
                catch (System.Text.Json.JsonException)
                {
                    observation.Limitations.Add(
                        "외부 DLL JSON 증거를 해석하지 못했습니다.");
                }
            }

            if (analyzedCount == 0)
            {
                observation.Limitations.Add(
                    "런타임 분석 대상 DLL Binary CustomAction을 찾지 못했습니다.");
            }
        }
        catch (Exception ex)
        {
            // 런타임 분석 실패를 기존 Sysmon 수집 결과와 분리
            observation.Limitations.Add(
                $"Binary 런타임 분석 제한: {ex.GetType().Name}");
        }
        finally
        {
            // MSI 데이터베이스 핸들 해제
            if (database != System.IntPtr.Zero)
            {
                MsiDatabaseReader.CloseDatabase(database);
            }
        }
    }

    private static void CompareSysmon(
        MsiExecutionExtendedResult result)
    {
        var install = result.InstallSysmon;
        var repair = result.RepairSysmon;

        if (!install.CollectionComplete ||
            !repair.CollectionComplete ||
            install.MsiRelatedProcessCount == 0 ||
            repair.MsiRelatedProcessCount == 0)
        {
            bool restricted =
                install.CollectionStatus ==
                    SysmonCollectionStatus.AccessRestricted ||
                repair.CollectionStatus ==
                    SysmonCollectionStatus.AccessRestricted;

            result.SysmonChecks.Add(
                new MsiExecutionEvidenceCheck
                {
                    Name = "SysmonAvailability",

                    InstallValue =
                        install.CollectionStatus.ToString(),

                    RepairValue =
                        repair.CollectionStatus.ToString(),

                    Status = restricted
                        ? MsiExecutionEvidenceComparisonStatus
                            .AccessRestricted
                        : MsiExecutionEvidenceComparisonStatus
                            .InsufficientEvidence,

                    Reason =
                        "양쪽 조회 범위에서 충분한 MSI 관련 프로세스 관측을 확보하지 못했습니다."
                });

            return;
        }

        AddCountCheck(
            result,
            "MsiProcessCount",
            install.MsiProcessCount,
            repair.MsiProcessCount);

        AddCountCheck(
            result,
            "MsiDescendantCount",
            install.MsiDescendantCount,
            repair.MsiDescendantCount);

        AddCountCheck(
            result,
            "MsiRelatedProcessCount",
            install.MsiRelatedProcessCount,
            repair.MsiRelatedProcessCount);

        AddCountCheck(
            result,
            "SystemMsiProcessCount",
            install.SystemMsiProcessCount,
            repair.SystemMsiProcessCount);

        AddCountCheck(
            result,
            "SystemMsiDescendantCount",
            install.SystemMsiDescendantCount,
            repair.SystemMsiDescendantCount);

        AddCountCheck(
            result,
            "SystemMsiRelatedProcessCount",
            install.SystemMsiRelatedProcessCount,
            repair.SystemMsiRelatedProcessCount);

        AddCountCheck(
            result,
            "LinkedParentCount",
            install.LinkedParentCount,
            repair.LinkedParentCount);
    }

    private static void AddCountCheck(
        MsiExecutionExtendedResult result,
        string name,
        int install,
        int repair)
    {
        result.SysmonChecks.Add(
            new MsiExecutionEvidenceCheck
            {
                Name = name,

                InstallValue = install.ToString(),

                RepairValue = repair.ToString(),

                Status = install == repair
                    ? MsiExecutionEvidenceComparisonStatus.Match
                    : MsiExecutionEvidenceComparisonStatus
                        .DifferenceObserved,

                Reason =
                    "사용자가 지정한 시간 범위의 관측 개수 비교입니다."
            });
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

    private static void SetPackageChanged(
        MsiExecutionExtendedResult result)
    {
        result.IdentityStatus =
            MsiExecutionIdentityStatus.PackageContentChanged;

        result.IdentityReason =
            "패키지 식별 과정에서 파일 내용 변경이 관측되었습니다.";
    }

    private static void SetIdentityHashFailure(
        MsiExecutionExtendedResult result,
        EvidenceFileHashStatus status)
    {
        result.IdentityStatus =
            status == EvidenceFileHashStatus.AccessRestricted
                ? MsiExecutionIdentityStatus.AccessRestricted
                : MsiExecutionIdentityStatus.InsufficientEvidence;

        result.IdentityReason =
            $"제품 식별용 해시 수집 상태: {status}";
    }

    private static void AddLimitations(
        MsiExecutionExtendedResult result)
    {
        result.Limitations.AddRange(
            new[]
            {
                "현재 MSI와 로그의 ProductCode 일치는 과거 패키지 내용의 동일성을 증명하지 않습니다.",

                "사용자가 지정한 조회 범위는 실제 MSI 실행 시작 및 종료 시간의 검증 결과가 아닙니다.",

                "조회 범위에 포함된 다른 MSI 실행 기록이 함께 수집될 수 있습니다.",

                "MSI 관련 프로세스 분류는 현재 선택한 패키지와의 직접 연결을 증명하지 않습니다.",

                "조회 범위 길이와 이벤트 보존 상태에 따라 관측 개수가 달라질 수 있습니다.",

                "Sysmon 수집 완료는 모든 실행 행위의 기록을 보증하지 않습니다.",

                "SYSTEM 계정 관측만으로 비인가 권한상승을 확정하지 않습니다.",

                "로그 원문 및 전체 프로세스 명령줄은 확장 분석 결과에 저장하지 않습니다.",

                "기존 위험 판정 및 검증 상태를 변경하지 않습니다."
            });
    }
}
