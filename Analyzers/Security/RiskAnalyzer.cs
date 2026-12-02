using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

public static class RiskAnalyzer
{
    // Windows 파일 시스템 Generic 권한 비트 정의
    private const uint GenericRead = 0x80000000;
    private const uint GenericWrite = 0x40000000;
    private const uint GenericExecute = 0x20000000;
    private const uint GenericAll = 0x10000000;

    // 전체 Generic 권한 비트 마스크
    private const uint GenericMask =
        GenericRead | GenericWrite |
        GenericExecute | GenericAll;

    private static readonly string[] BroadGroupSids =
    {
        "S-1-1-0",
        "S-1-5-11",
        "S-1-5-32-545"
    };

    private enum AclCheck
    {
        Unknown,
        NotWritable,
        Writable
    }

    // 기존 위험 분석 결과와 신규 세부 ACL 분석 근거 연결
    public static AnalysisResult AnalyzeWithDetailedAcl(
        string filePath,
        string productName,
        string productVersion,
        CustomActionInfo action,
        CustomActionTargetInfo? targetInfo)
    {
        ArgumentNullException.ThrowIfNull(action);

        // 기존 위험 판정 로직을 그대로 사용
        AnalysisResult result = AnalyzeStructured(
            filePath,
            productName,
            productVersion,
            action.Action,
            action.Type,
            action.Target);
        // MSI Binary 정적 분석 결과 전달
        result.BinaryReference = action.BinaryReference;

        // 세부 경로 분석 정보가 없는 경우 기존 결과만 반환
        if (targetInfo == null)
        {
            result.DetailedAclLinkReason =
                "CustomAction 경로 분석 정보가 없습니다.";

            return result;
        }

        // 다른 CustomAction의 분석 결과 연결 방지
        if (!string.Equals(
                action.Action,
                targetInfo.ActionName,
                StringComparison.Ordinal) ||
            action.Type != targetInfo.OriginalType ||
            result.BaseActionType != targetInfo.BaseType ||
            !string.Equals(
                action.Source,
                targetInfo.OriginalSource,
                StringComparison.Ordinal) ||
            !string.Equals(
                action.Target,
                targetInfo.OriginalTarget,
                StringComparison.Ordinal))
        {
            result.DetailedAclLinkReason =
                "CustomAction 식별 정보가 일치하지 않습니다.";

            return result;
        }

        // 기존 실행 모드가 잘못된 경우 신규 분석 보류
        if (!result.IsExecutionModeValid)
        {
            result.DetailedAclLinkReason =
                "유효하지 않은 CustomAction 실행 모드입니다.";

            return result;
        }

        // 민감한 참조는 통합 분석기의 제한 정책을 적용
        result.DetailedAclAnalysisAttempted = true;

        try
        {
            CustomActionAclAnalysisResult detailed =
                CustomActionAclAnalyzer.Analyze(
                    targetInfo,
                    result.IsElevatedCandidate,
                    result.BaseActionType == 34 &&
                    result.ActionKind == CustomActionKind.Exe &&
                    result.PathAnalysisSupported
                        ? result.LegacyValidatedFilePath
                        : null);

            // 분석 결과의 식별 정보 재확인
            if (!string.Equals(
                    detailed.ActionName,
                    result.ActionName,
                    StringComparison.Ordinal) ||
                detailed.OriginalType != result.ActionType ||
                detailed.BaseType != result.BaseActionType ||
                detailed.IsElevatedCandidate !=
                    result.IsElevatedCandidate)
            {
                result.DetailedAclLinkReason =
                    "통합 ACL 결과의 식별 정보가 일치하지 않습니다.";

                return result;
            }

            // 분석 과정에서 변경이 보고된 결과는 연결하지 않음
            if (detailed.ModificationReported ||
                detailed.RiskVerdictChangeReported)
            {
                result.DetailedAclLinkReason =
                    "통합 ACL 분석의 안전성 상태를 확인해야 합니다.";

                return result;
            }

            // 정적 분석 결과가 실행 검증으로 승격되는 것을 방지
            if (detailed.RuntimePathVerified ||
                detailed.RuntimeExecutionVerified ||
                detailed.EffectiveAccessFullyVerified ||
                detailed.UnauthorizedPrivilegeEscalationVerified ||
                detailed.Targets.Any(target =>
                    target.RuntimePathVerified ||
                    target.RuntimeExecutionVerified ||
                    target.EffectiveAccessFullyVerified ||
                    target.UnauthorizedPrivilegeEscalationVerified))
            {
                result.DetailedAclLinkReason =
                    "현재 분석 범위를 초과한 검증 상태가 포함되어 있습니다.";

                return result;
            }

            // 기존 위험 등급과 검증 상태는 변경하지 않음
            result.DetailedAclResult = detailed;
            result.DetailedAclEvidenceLinked = true;

            result.DetailedAclLinkReason =
                "기존 위험 판정을 유지하고 세부 ACL 분석 결과를 연결했습니다.";

            return result;
        }
        catch (Exception ex)
        {
            // 신규 분석 실패가 기존 위험 분석에 영향을 주지 않도록 처리
            result.DetailedAclLinkReason =
                "세부 ACL 분석 결과 연결 실패: " +
                ex.GetType().Name;

            return result;
        }
    }

    public static AnalysisResult AnalyzeStructured(
        string filePath,
        string productName,
        string productVersion,
        string actionName,
        int actionType,
        string target)
    {

        var actionInfo = new CustomActionInfo
        {
            Action = actionName,
            Type = actionType,
            Source = "",
            Target = target,
            Condition = ""
        };

        // CustomAction 유형 분류
        CustomActionClassification classification =
            CustomActionClassifier.Classify(actionInfo);

        var result = new AnalysisResult
        {

            // CustomAction Binary 정적 분석 결과 전달
            BinaryReference = actionInfo.BinaryReference,FilePath = filePath,
            ProductName = productName,
            ProductVersion = productVersion,

            ActionName = actionName,
            ActionType = actionType,
            TargetPath = target,

            // CustomAction 분류 결과
            BaseActionType = classification.BaseType,
            ActionKind = classification.Kind,
            ActionDescription = classification.Description,

            // 실행 속성
            IsDeferred =
                classification.ExecutionMode ==
                CustomActionExecutionMode.Deferred,
            NoImpersonate = classification.NoImpersonate,

            // 실행 모드 분석 결과 저장
            IsInScript = classification.IsInScript,
            ExecutionMode = classification.ExecutionMode,
            ExecutionModeDescription = classification.ExecutionModeDescription,
            IsExecutionModeValid = classification.IsExecutionModeValid,
            IsElevatedCandidate = classification.IsElevatedCandidate,

            Risk = RiskStatus.Unknown,
            Acl = AclStatus.Unknown,
            Verification = VerificationStatus.NotVerified,

            PathAnalysisSupported = false
        };


        // ACL 및 위험 분석의 상세 근거 생성
        var output = new StringBuilder();

        output.AppendLine();
        output.AppendLine("========== ACL & RISK ANALYSIS ==========");
        output.AppendLine($"CustomAction : {actionName}");

        // 잘못된 실행 모드 조합 처리
        if (!result.IsExecutionModeValid)
        {
            result.AnalysisStatus = ActionAnalysisStatus.Invalid;

            result.AnalysisStatusReason =
                "잘못된 CustomAction 실행 모드 조합입니다.";

            result.Risk = RiskStatus.ReviewRequired;

            output.AppendLine(result.AnalysisStatusReason);

            result.Evidence = output.ToString();
            return result;
        }

        // 현재 위험 분석 규칙의 적용 대상 확인
        if (!result.IsElevatedCandidate)
        {
            result.AnalysisStatus = ActionAnalysisStatus.NotApplicable;

            result.AnalysisStatusReason =
                "현재 고권한 실행 후보 분석 규칙의 적용 대상이 아닙니다.";

            output.AppendLine(result.AnalysisStatusReason);

            result.Evidence = output.ToString();
            return result;
        }

        var match = Regex.Match(
            target,
            @"(?:^|\s)-File\s+(?:""([^""]+)""|'([^']+)'|(\S+))",
            RegexOptions.IgnoreCase);

        if (!match.Success)
        {
            result.PathAnalysisSupported = false;

            // 지원하지 않는 경로 분석 유형
            result.AnalysisStatus = ActionAnalysisStatus.Unsupported;

            result.AnalysisStatusReason =
                "현재 분석 엔진에서 지원하지 않는 경로 형식입니다.";

            result.AnalysisLimitation =
                "현재 ACL 경로 분석은 PowerShell -File 대상만 지원합니다.";

            output.AppendLine(
                "Path Analysis : NOT SUPPORTED");

            output.AppendLine(
                $"Limitation : {result.AnalysisLimitation}");

            result.Evidence = output.ToString();
            return result;
        }

        string scriptPath = match.Groups[1].Success
            ? match.Groups[1].Value
            : match.Groups[2].Success
                ? match.Groups[2].Value
                : match.Groups[3].Value;

        output.AppendLine($"Script Path : {scriptPath}");

        // 기존 분석기에도 신규 ACL 경로 적합성 검사 적용
        var legacyPathCandidate =
            CustomActionAclTargetSelector.Evaluate(
                actionName,
                scriptPath,
                CustomActionAclTargetRole.ReferencedResource,
                AclObjectKind.File);

        bool legacyPathAllowed =
            legacyPathCandidate.Status ==
                CustomActionAclTargetStatus.Candidate;

        // 로컬 고정 드라이브 및 경로 구성 요소 검사
        if (legacyPathAllowed)
        {
            try
            {
                string? root = Path.GetPathRoot(scriptPath);

                if (string.IsNullOrWhiteSpace(root) ||
                    new DriveInfo(root).DriveType != DriveType.Fixed)
                {
                    legacyPathAllowed = false;
                }
                else
                {
                    string current = root;

                    var attributes = File.GetAttributes(current);

                    if ((attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        legacyPathAllowed = false;
                    }

                    string[] segments = scriptPath
                        .Substring(root.Length)
                        .Split(
                            '\\',
                            StringSplitOptions.RemoveEmptyEntries);

                    foreach (string segment in segments)
                    {
                        if (!legacyPathAllowed)
                        {
                            break;
                        }

                        string deviceName =
                            segment.Split('.')[0]
                                .TrimEnd()
                                .ToUpperInvariant();

                        bool reservedName =
                            deviceName is "CON" or "PRN" or
                                "AUX" or "NUL" or "CONIN$" or "CONOUT$" ||
                            (deviceName.Length == 4 &&
                             (deviceName.StartsWith("COM",
                                  StringComparison.Ordinal) ||
                              deviceName.StartsWith("LPT",
                                  StringComparison.Ordinal)) &&
                             "123456789¹²³".Contains(deviceName[3]));

                        if (reservedName ||
                            segment.EndsWith('.') ||
                            segment.EndsWith(' '))
                        {
                            legacyPathAllowed = false;
                            break;
                        }

                        current = Path.Combine(current, segment);

                        attributes = File.GetAttributes(current);

                        if ((attributes &
                            (FileAttributes.ReparsePoint |
                             FileAttributes.Device)) != 0)
                        {
                            legacyPathAllowed = false;
                            break;
                        }
                    }
                }
            }
            catch (Exception)
            {
                // 안전성을 확인하지 못한 경로는 분석하지 않음
                legacyPathAllowed = false;
            }
        }

        output.AppendLine(
            $"Legacy ACL Path Safety Check: " +
            $"{(legacyPathAllowed ? "PASSED" : "RESTRICTED")}");

        if (!legacyPathAllowed ||
            !Path.IsPathFullyQualified(scriptPath) ||
            !File.Exists(scriptPath))
        {
            result.PathAnalysisSupported = false;

            // 대상 파일 경로 확인 실패
            result.AnalysisStatus = ActionAnalysisStatus.Unresolved;

            result.AnalysisStatusReason =
                "대상 파일의 실제 경로 또는 존재 여부를 확인하지 못했습니다.";

            result.AnalysisLimitation =
                "대상 스크립트 경로가 없거나 실제 파일을 확인할 수 없습니다.";

            output.AppendLine(
                "Path Analysis : UNRESOLVED");

            output.AppendLine(
                $"Limitation : {result.AnalysisLimitation}");

            result.Evidence = output.ToString();
            return result;
        }

        // 실제 파일 경로 확인 완료
        result.PathAnalysisSupported = true;
        result.AnalysisLimitation = "";

        // 기존 분석에서 확인한 경로를 보조 ACL 근거로 보존
        result.LegacyValidatedFilePath = scriptPath;

        // 대상 스크립트 파일의 ACL 검사
        AclCheck fileAcl = CheckAcl(
            scriptPath, false, output);

        // 대상 파일의 직접 부모 디렉터리 검사
        string? directParent =
            Path.GetDirectoryName(scriptPath);

        AclCheck directParentAcl =
            string.IsNullOrWhiteSpace(directParent)
                ? AclCheck.Unknown
                : CheckAcl(directParent, true, output);

        // 직접 부모를 제외한 상위 디렉터리 검사
        string? ancestor = directParent == null
            ? null
            : Directory.GetParent(directParent)?.FullName;

        AclCheck ancestorAcl =
            ancestor == null
                ? AclCheck.NotWritable
                : CheckDirectoryChain(ancestor, output);

        // 대상 파일과 디렉터리의 위험 근거를 분리
        bool fileWritable =
            fileAcl == AclCheck.Writable;

        bool directoryReview =
            directParentAcl == AclCheck.Writable ||
            ancestorAcl == AclCheck.Writable;

        bool unknown =
            fileAcl == AclCheck.Unknown ||
            directParentAcl == AclCheck.Unknown ||
            ancestorAcl == AclCheck.Unknown;

        // ACL 분석 수행 상태 저장
        if (unknown)
        {
            result.AnalysisStatus = ActionAnalysisStatus.Failed;

            result.AnalysisStatusReason =
                "일부 파일 또는 디렉터리의 ACL 판정을 완료하지 못했습니다.";
        }
        else
        {
            result.AnalysisStatus = ActionAnalysisStatus.Analyzed;

            result.AnalysisStatusReason =
                "현재 지원하는 파일 및 디렉터리 ACL 분석을 완료했습니다.";
        }


        // 대상 파일 ACL 상태와 전체 경로 위험 상태를 분리
        result.Acl = fileWritable
            ? AclStatus.Detected
            : unknown
                ? AclStatus.Unknown
                : AclStatus.NotConfirmed;

        // ACL 분석 결과를 기반으로 위험 판정
        // 실행 모드 유효성과 고권한 실행 후보 여부는 앞에서 확인함
        if (fileWritable)
        {
            result.Risk = RiskStatus.Potential;
        }
        else if (directoryReview)
        {
            result.Risk = RiskStatus.ReviewRequired;
        }
        else if (unknown)
        {
            result.Risk = RiskStatus.Unknown;
        }
        else
        {
            result.Risk = RiskStatus.ReviewRequired;
        }

        output.AppendLine();
        output.AppendLine(
            "========== ACL PATH ASSESSMENT ==========");

        output.AppendLine(
            $"Target File ACL       : {fileAcl}");

        output.AppendLine(
            $"Direct Parent ACL     : {directParentAcl}");

        output.AppendLine(
            $"Ancestor Directory ACL: {ancestorAcl}");

        output.AppendLine(
            $"Target File Risk      : {fileWritable}");

        output.AppendLine(
            $"Directory Review      : {directoryReview}");

        if (directoryReview)
        {
            output.AppendLine(
                "Directory permissions require additional review.");

            output.AppendLine(
                "Directory permissions alone do not confirm " +
                "target file modification.");
        }

        output.AppendLine();
        output.AppendLine("========== PRE-INSTALL SECURITY REVIEW ==========");

        // 잠재적 권한상승 위험에 대한 보안 검토 안내
        if (result.Risk == RiskStatus.Potential)
        {
            output.AppendLine("Assessment : POTENTIAL PRIVILEGE RISK");
            output.AppendLine();
            output.AppendLine("[Risk Explanation]");
            output.AppendLine(
                $"Execution Mode : {result.ExecutionMode}");

            output.AppendLine(
                "The CustomAction is an elevated execution candidate.");

            output.AppendLine(
                "Modification-related ACL permissions were detected");

            output.AppendLine(
                "on the target script for a broad user group.");

            output.AppendLine(
                "Effective write access requires separate verification.");
            output.AppendLine("If the action runs with elevated privileges,");
            output.AppendLine("modified script content may execute with those privileges.");

            output.AppendLine();
            output.AppendLine("[Recommended Actions]");
            output.AppendLine("1. Move the script to a protected installation directory.");
            output.AppendLine("2. Restrict write permissions for non-administrative users.");
            output.AppendLine("3. Verify the integrity of scripts before elevated execution.");
            output.AppendLine("4. Re-run MSI and ACL analysis after remediation.");

            output.AppendLine();
            output.AppendLine("[Important Limitation]");
            output.AppendLine("POTENTIAL does not confirm unauthorized privilege escalation.");
            output.AppendLine("Actual execution conditions require separate verification.");
        }

        else if (directoryReview)
        {
            output.AppendLine(
                "Assessment : DIRECTORY PATH REVIEW REQUIRED");

            output.AppendLine();
            output.AppendLine("[Risk Explanation]");

            output.AppendLine(
                "Modification-related permissions were detected " +
                "in one or more directories.");

            output.AppendLine(
                "Direct modification of the target script " +
                "has not been confirmed.");

            output.AppendLine();
            output.AppendLine("[Recommended Actions]");

            output.AppendLine(
                "1. Review permissions on the target file.");

            output.AppendLine(
                "2. Review parent and ancestor directory permissions.");

            output.AppendLine(
                "3. Verify effective permissions for standard users.");

            output.AppendLine();
            output.AppendLine("[Important Limitation]");

            output.AppendLine(
                "Directory permissions alone do not confirm " +
                "a privilege escalation vulnerability.");
        }
        else if (result.Acl == AclStatus.Unknown)
        {
            output.AppendLine(
                "Assessment : MANUAL REVIEW REQUIRED");

            output.AppendLine(
                "Reason : One or more ACL checks could not be completed.");

            output.AppendLine(
                "Action : Verify effective permissions manually.");
        }

        else
        {
            output.AppendLine("Assessment : NO MATCHING POTENTIAL RISK CONFIRMED");
            output.AppendLine("No matching elevated and user-writable script path");
            output.AppendLine("was confirmed by the current analysis rules.");
            output.AppendLine("This does not guarantee that the MSI is secure.");
        }



        // 기존 ACL 기반 위험 판정 보존
        result.AclBasedRisk = result.Risk;

        // 현재 실행 사용자 기준 구조화된 접근 검사
        EffectiveAccessResult effectiveAccess =
            EffectiveAccessAnalyzer.AnalyzeStructured(scriptPath);

        result.EffectiveAccess = effectiveAccess;

        output.AppendLine(effectiveAccess.Evidence);

        // ACL 분석과 실제 파일 접근 검사 결과 비교
        if (effectiveAccess.Status ==
            EffectiveAccessStatus.StandardUserRequired)
        {
            result.AccessAssessment =
                "STANDARD USER CONTEXT REQUIRED";
        }
        else if (effectiveAccess.Status !=
                 EffectiveAccessStatus.Completed)
        {
            result.AccessAssessment =
                "EFFECTIVE ACCESS INCOMPLETE";
        }
        else if (effectiveAccess.WriteAccess ==
                 FileAccessStatus.Denied)
        {
            result.AccessAssessment = fileWritable
                ? "ACL INDICATOR PRESENT / WRITE REQUEST DENIED"
                : "WRITE REQUEST DENIED FOR CURRENT USER";
        }
        else if (effectiveAccess.WriteAccess ==
                 FileAccessStatus.Allowed)
        {
            result.AccessAssessment =
                "WRITE REQUEST ALLOWED FOR CURRENT USER";
        }
        else
        {
            result.AccessAssessment =
                "EFFECTIVE ACCESS UNKNOWN";
        }

        // 기존 ACL 판정과 사용자별 접근 검사 결과를 함께 표시
        output.AppendLine();
        output.AppendLine(
            "========== COMBINED SECURITY ASSESSMENT ==========");

        output.AppendLine(
            $"ACL Based Risk : {result.AclBasedRisk}");

        output.AppendLine(
            $"Current User   : {effectiveAccess.CurrentUser}");

        output.AppendLine(
            $"Write Access   : {effectiveAccess.WriteAccess}");

        output.AppendLine(
            $"Assessment     : {result.AccessAssessment}");

        output.AppendLine(
            $"Risk Status    : {result.Risk}");

        output.AppendLine(
            "Note : Effective access applies to the current user only.");

        output.AppendLine(
            "Note : File deletion and replacement were not tested.");

        output.AppendLine(
            "Note : Unauthorized privilege escalation is not confirmed.");

        // 분석 완료와 보안 안전성 확인은 서로 구분
        output.AppendLine(
            "Note: Analysis completion does not confirm security.");

        result.Evidence = output.ToString();
        return result;
    }

    // 대상 폴더부터 최상위 디렉터리까지 ACL을 순차적으로 검사
    private static AclCheck CheckDirectoryChain(
        string? folder,
        StringBuilder output)
    {
        if (string.IsNullOrWhiteSpace(folder))
            return AclCheck.Unknown;

        bool writableFound = false;
        bool unknownFound = false;

        string? current = Path.GetFullPath(folder);

        while (!string.IsNullOrEmpty(current))
        {
            AclCheck check = CheckAcl(
                current,
                true,
                output);

            if (check == AclCheck.Writable)
                writableFound = true;

            if (check == AclCheck.Unknown)
                unknownFound = true;

            string? parent = Directory.GetParent(current)?.FullName;

            if (string.Equals(
                current,
                parent,
                StringComparison.OrdinalIgnoreCase))
                break;

            current = parent;
        }

        // 하나라도 쓰기 권한이 확인되면 잠재적 쓰기 경로로 분류
        if (writableFound)
            return AclCheck.Writable;

        if (unknownFound)
            return AclCheck.Unknown;

        return AclCheck.NotWritable;
    }



    // Generic 권한을 Windows 파일 시스템의 개별 권한으로 변환
    private static FileSystemRights MapGenericRights(
        FileSystemRights originalRights)
    {
        uint rawRights =
            unchecked((uint)(int)originalRights);

        // 기존 명시적 권한은 유지
        uint mappedRights = rawRights & ~GenericMask;

        // Windows 파일 시스템 표준 권한 매핑
        if ((rawRights & GenericRead) != 0)
            mappedRights |= 0x00120089;

        if ((rawRights & GenericWrite) != 0)
            mappedRights |= 0x00120116;

        if ((rawRights & GenericExecute) != 0)
            mappedRights |= 0x001200A0;

        if ((rawRights & GenericAll) != 0)
            mappedRights |= 0x001F01FF;

        return (FileSystemRights)unchecked((int)mappedRights);
    }



    // 파일 및 디렉터리의 세부 ACL 권한과 Generic 권한 검사
    private static AclCheck CheckAcl(
        string path, bool directory, StringBuilder output)
    {
        output.AppendLine();
        output.AppendLine(directory
            ? $"[DIRECTORY ACL] {path}"
            : $"[FILE ACL] {path}");

        try
        {
            FileSystemSecurity security = directory
                ? new DirectoryInfo(path).GetAccessControl()
                : new FileInfo(path).GetAccessControl();

            var rules = security.GetAccessRules(
                true, true, typeof(SecurityIdentifier));

            bool allowCreateFile = false;
            bool allowModify = false;
            bool allowDelete = false;
            bool allowCreateDirectory = false;
            bool allowDeleteChildren = false;
            bool allowChangePermission = false;

            bool denyFound = false;
            bool genericFound = false;

            foreach (FileSystemAccessRule rule in rules)
            {
                string sid = rule.IdentityReference.Value;

                if (Array.IndexOf(BroadGroupSids, sid) < 0)
                    continue;


                // 상속 전용 규칙은 현재 객체에 직접 적용되지 않음
                if ((rule.PropagationFlags &
                     PropagationFlags.InheritOnly) != 0)
                {
                    output.AppendLine(
                        $"SID: {sid} | {rule.AccessControlType}");

                    output.AppendLine(
                        $"Original Rights: {rule.FileSystemRights}");

                    output.AppendLine(
                        "ACL Rule: INHERIT ONLY / SKIPPED");

                    continue;
                }

                uint rawRights =
                    unchecked((uint)(int)rule.FileSystemRights);

                uint genericRights = rawRights & GenericMask;

                // Generic 권한을 개별 파일 시스템 권한으로 변환
                FileSystemRights rights =
                    MapGenericRights(rule.FileSystemRights);

                if (genericRights != 0)
                {
                    genericFound = true;

                    output.AppendLine(
                        $"SID: {sid} | {rule.AccessControlType}");

                    output.AppendLine(
                        $"Generic Rights: 0x{genericRights:X8}");

                    output.AppendLine(
                        $"Original Rights: {rule.FileSystemRights}");

                    output.AppendLine(
                        $"Mapped Rights: {rights}");

                    output.AppendLine(
                        $"Inherited: {rule.IsInherited}");
                }

                FileSystemRights createFileMask =
                    FileSystemRights.CreateFiles;

                FileSystemRights modifyMask = directory
                    ? FileSystemRights.WriteAttributes |
                      FileSystemRights.WriteExtendedAttributes
                    : FileSystemRights.WriteData |
                      FileSystemRights.AppendData |
                      FileSystemRights.WriteAttributes |
                      FileSystemRights.WriteExtendedAttributes;

                FileSystemRights deleteMask =
                    FileSystemRights.Delete;

                FileSystemRights createDirectoryMask =
                    FileSystemRights.CreateDirectories;

                FileSystemRights deleteChildrenMask =
                    FileSystemRights.DeleteSubdirectoriesAndFiles;

                FileSystemRights permissionMask =
                    FileSystemRights.ChangePermissions |
                    FileSystemRights.TakeOwnership;

                bool createFile =
                    directory &&
                    (rights & createFileMask) != 0;

                bool modify =
                    (rights & modifyMask) != 0;

                bool delete =
                    (rights & deleteMask) != 0;

                bool createDirectory =
                    directory &&
                    (rights & createDirectoryMask) != 0;

                bool deleteChildren =
                    directory &&
                    (rights & deleteChildrenMask) != 0;

                bool changePermission =
                    (rights & permissionMask) != 0;

                bool hasRelevantPermission =
                    createFile || modify || delete ||
                    createDirectory || deleteChildren ||
                    changePermission;

                if (!hasRelevantPermission)
                    continue;

                output.AppendLine(
                    $"SID: {sid} | {rule.AccessControlType}");

                output.AppendLine(
                    $"Original Rights: {rule.FileSystemRights}");

                output.AppendLine(
                    $"Inherited: {rule.IsInherited}");

                if (rule.AccessControlType == AccessControlType.Deny)
                {
                    denyFound = true;
                    continue;
                }

                allowCreateFile |= createFile;
                allowModify |= modify;
                allowDelete |= delete;
                allowCreateDirectory |= createDirectory;
                allowDeleteChildren |= deleteChildren;
                allowChangePermission |= changePermission;
            }

            output.AppendLine();
            output.AppendLine("[PERMISSION BREAKDOWN]");

            if (directory)
            {
                output.AppendLine(
                    $"Create File       : {allowCreateFile}");

                output.AppendLine(
                    $"Modify Metadata   : {allowModify}");

                output.AppendLine(
                    $"Delete Directory  : {allowDelete}");

                output.AppendLine(
                    $"Create Directory  : {allowCreateDirectory}");

                output.AppendLine(
                    $"Delete Children   : {allowDeleteChildren}");
            }
            else
            {
                output.AppendLine(
                    $"Modify File       : {allowModify}");

                output.AppendLine(
                    $"Delete File       : {allowDelete}");
            }

            output.AppendLine(
                $"Change Permission : {allowChangePermission}");

            output.AppendLine(
                $"Deny Rule Found   : {denyFound}");

            output.AppendLine(
                $"Generic Rights Found : {genericFound}");

            // 명시적인 Deny 규칙은 별도 검토
            if (denyFound)
            {
                output.AppendLine(
                    "ACL Assessment : DENY CONFLICT / REVIEW REQUIRED");

                return AclCheck.Unknown;
            }

            // 명시적으로 확인된 변경 권한은 유지
            bool writable =
                allowCreateFile ||
                allowModify ||
                allowDelete ||
                allowDeleteChildren ||
                allowChangePermission;

            if (writable)
            {
                output.AppendLine(
                    "ACL Assessment : MODIFICATION PERMISSION DETECTED");

                return AclCheck.Writable;
            }


            output.AppendLine(
                "ACL Assessment : NO MATCHING MODIFICATION PERMISSION");

            return AclCheck.NotWritable;
        }
        catch (Exception ex)
        {
            output.AppendLine($"ACL Error: {ex.Message}");
            return AclCheck.Unknown;
        }
    }

}
