using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// CustomAction 실행 경로 통합 정적 분석기
public static class CustomActionPathAnalyzer
{
    public static CustomActionTargetInfo Analyze(
        CustomActionInfo action,
        List<MsiPropertyInfo>? properties = null,
        List<MsiDirectoryInfo>? directories = null,
        List<MsiFileInfo>? files = null,
        List<MsiComponentInfo>? components = null)
    {
        ArgumentNullException.ThrowIfNull(action);

        // 기존 Source 및 Target 의미 분석 재사용
        var target = CustomActionTargetAnalyzer.Analyze(action);

        var result = new CustomActionPathInfo
        {
            ActionName = target.ActionName,
            BaseType = target.BaseType
        };

        target.PathAnalysis = result;

        AddLimitation(
            result,
            "정적 분석 결과는 실제 설치 또는 실행 경로를 보장하지 않습니다.");

        AddLimitation(
            result,
            "경로 분석만으로 파일 존재, ACL 위험 또는 권한상승을 확정하지 않습니다.");

        AddStage(
            result,
            "SOURCE TARGET SEMANTICS",
            target.AnalysisStatus.ToString().ToUpperInvariant(),
            target.AnalysisReason);

        // 의미 분석 실패 시 후속 경로 분석 중단
        if (target.AnalysisStatus !=
            CustomActionTargetAnalysisStatus.Analyzed)
        {
            var status = target.AnalysisStatus switch
            {
                CustomActionTargetAnalysisStatus.Invalid =>
                    CustomActionPathStatus.Invalid,

                CustomActionTargetAnalysisStatus.Unsupported =>
                    CustomActionPathStatus.Unsupported,

                _ => CustomActionPathStatus.NotAnalyzed
            };

            Complete(result, status, target.AnalysisReason);

            return target;
        }

        // Formatted Target은 실행 여부와 별도로 정적 해석
        if (target.IsFormattedTarget)
        {
            result.FormattedTarget =
                MsiFormattedStringResolver.Resolve(
                    target.OriginalTarget,
                    properties,
                    directories,
                    files,
                    components);

            AddStage(
                result,
                "FORMATTED TARGET",
                result.FormattedTarget.Status,
                result.FormattedTarget.Reason);

            AddLimitation(
                result,
                result.FormattedTarget.AnalysisLimitation);

            result.ContainsSensitiveReference =
                result.FormattedTarget.ContainsSensitiveReference;
        }

        // 값 설정 및 오류 메시지 유형은 실행 경로 분석에서 제외
        if (!target.IsExecutionAction)
        {
            Complete(
                result,
                CustomActionPathStatus.NotApplicable,
                "직접 실행 리소스의 경로를 분석하는 유형이 아닙니다.");

            return target;
        }

        // Directory Source 참조 분석
        if (target.SourceKind == CustomActionSourceKind.Directory)
        {
            MsiDirectoryReferenceResolver.AnalyzeSource(
                target,
                directories);

            if (target.DirectorySourceReference != null)
            {
                var reference = target.DirectorySourceReference;

                AddStage(
                    result,
                    "DIRECTORY SOURCE",
                    reference.Status,
                    reference.Reason);

                AddLimitation(
                    result,
                    reference.AnalysisLimitation);

                if (reference.Status == "ESTIMATED")
                {
                    result.EstimatedWorkingDirectory =
                        target.EstimatedWorkingDirectory;
                }
            }
            else
            {
                AddStage(
                    result,
                    "DIRECTORY SOURCE",
                    "NOT ANALYZED",
                    "Directory Source 분석 결과가 없습니다.");
            }
        }

        // File Source 참조 분석
        if (target.SourceKind == CustomActionSourceKind.File)
        {
            MsiFileReferenceResolver.AnalyzeSource(
                target,
                files);

            if (target.FileSourceReference != null)
            {
                var reference = target.FileSourceReference;

                AddStage(
                    result,
                    "FILE SOURCE",
                    reference.Status,
                    reference.Reason);

                AddLimitation(
                    result,
                    reference.AnalysisLimitation);

                if (reference.Status == "ESTIMATED")
                {
                    result.EstimatedExecutionPath =
                        target.EstimatedSourceFilePath;

                    result.ExecutionPathType = "ABSOLUTE";
                }
            }
            else
            {
                AddStage(
                    result,
                    "FILE SOURCE",
                    "NOT ANALYZED",
                    "File Source 분석 결과가 없습니다.");
            }
        }

        // Type 50 Property 기반 실행 파일 분석
        if (target.BaseType == 50)
        {
            result.PropertySource =
                MsiFormattedStringResolver.Resolve(
                    "[" + target.SourceReference + "]",
                    properties,
                    directories,
                    files,
                    components);

            AddStage(
                result,
                "PROPERTY SOURCE",
                result.PropertySource.Status,
                result.PropertySource.Reason);

            AddLimitation(
                result,
                result.PropertySource.AnalysisLimitation);

            result.ContainsSensitiveReference |=
                result.PropertySource.ContainsSensitiveReference;

            // Directory 치환 결과를 실행 파일 Property 값으로
            // 잘못 사용하는 것을 방지
            bool propertyReferenceOnly =
                result.PropertySource.References.Count == 1 &&
                result.PropertySource.References[0].Kind ==
                    MsiFormattedReferenceKind.Property;

            if (!propertyReferenceOnly)
            {
                AddStage(
                    result,
                    "PROPERTY SOURCE TYPE",
                    "RUNTIME REQUIRED",
                    "실행 파일 Property의 정적 값으로 확정할 수 없습니다.");
            }
        }

        // Binary 내부 리소스의 실제 추출 경로는 미확정
        if (target.SourceKind == CustomActionSourceKind.Binary)
        {
            // Binary 테이블 참조 확인 결과
            var binaryReference = action.BinaryReference;

            string referenceStatus = binaryReference?.Status switch
            {
                MsiBinaryReferenceStatus.ReferenceFound =>
                    "REFERENCE VERIFIED",

                MsiBinaryReferenceStatus.ReferenceNotFound =>
                    "REFERENCE NOT FOUND",

                MsiBinaryReferenceStatus.TableMissing =>
                    "TABLE MISSING",

                MsiBinaryReferenceStatus.EmptyReference =>
                    "INVALID REFERENCE",

                _ => "NOT ANALYZED"
            };

            string referenceReason = binaryReference?.Status switch
            {
                MsiBinaryReferenceStatus.ReferenceFound =>
                    "Binary 테이블에서 실행 리소스 참조를 확인했습니다.",

                MsiBinaryReferenceStatus.ReferenceNotFound =>
                    "Binary 테이블에 해당 참조가 존재하지 않습니다.",

                MsiBinaryReferenceStatus.TableMissing =>
                    "Binary 테이블이 존재하지 않습니다.",

                MsiBinaryReferenceStatus.EmptyReference =>
                    "Binary 참조 이름이 비어 있습니다.",

                _ => "Binary 참조 분석 결과가 제공되지 않았습니다."
            };

            AddStage(
                result,
                "BINARY SOURCE",
                referenceStatus,
                referenceReason);

            // Binary 리소스의 실제 정적 분석 결과 반영
            string contentStatus = binaryReference?.ContentStatus switch
            {
                MsiBinaryContentStatus.PeDll => "ANALYZED",
                MsiBinaryContentStatus.PeExecutable => "ANALYZED",
                MsiBinaryContentStatus.InvalidPe => "PARTIAL",
                MsiBinaryContentStatus.ReadFailed => "ERROR",
                MsiBinaryContentStatus.SizeLimitExceeded => "PARTIAL",
                MsiBinaryContentStatus.NotApplicable => "NOT APPLICABLE",
                MsiBinaryContentStatus.NotAnalyzed => "NOT VERIFIED",
                _ => "NOT VERIFIED"
            };

            string contentReason;

            if (binaryReference == null)
            {
                contentReason = "Binary 분석 결과가 제공되지 않았습니다.";
            }
            else
            {
                contentReason =
                    $"Content Status: {binaryReference.ContentStatus}; " +
                    $"Content Analyzed: {binaryReference.ContentAnalyzed}; " +
                    $"PE Image: {binaryReference.IsPeImage}; " +
                    $"DLL Image: {binaryReference.IsDllImage}; " +
                    $"Machine: {(binaryReference.Machine.HasValue ? $"0x{binaryReference.Machine.Value:X4}" : "UNKNOWN")}; " +
                    $"Size: {binaryReference.ContentSize} bytes; " +
                    $"SHA-256: {(string.IsNullOrWhiteSpace(binaryReference.ContentSha256) ? "NOT AVAILABLE" : binaryReference.ContentSha256)}; " +
                    $"Reason: {binaryReference.ContentAnalysisReason}";
            }

            AddStage(
                result,
                "BINARY CONTENT",
                contentStatus,
                contentReason);

            // 실제 파일 시스템 경로는 런타임 증거 필요
            AddStage(
                result,
                "BINARY EXECUTION PATH",
                "RUNTIME REQUIRED",
                "실제 추출 위치와 실행 경로는 런타임 확인이 필요합니다.");

            AddLimitation(
                result,
                "Binary 테이블 참조 확인은 내부 실행 리소스의 무결성이나 안전성을 보장하지 않습니다.");

            AddLimitation(
                result,
                "Binary 리소스 이름은 실제 파일 시스템 경로가 아니므로 직접 ACL 검사 대상으로 사용할 수 없습니다.");

            AddLimitation(
                result,
                "실제 실행 경로와 권한상승 여부는 별도의 런타임 증거가 필요합니다.");
        }

        // Property 기반 스크립트 본문은 경로로 간주하지 않음
        if (target.BaseType == 53 || target.BaseType == 54)
        {
            AddStage(
                result,
                "SCRIPT PROPERTY SOURCE",
                "RUNTIME REQUIRED",
                "Property 기반 스크립트 본문은 파일 경로가 아닙니다.");

            AddLimitation(
                result,
                "Property 기반 스크립트 본문은 실행하거나 해석하지 않습니다.");
        }

        if (target.TargetKind == CustomActionTargetKind.InlineScript)
        {
            AddStage(
                result,
                "INLINE SCRIPT",
                "RUNTIME REQUIRED",
                "인라인 스크립트의 실행 동작은 정적 경로 분석 범위 밖입니다.");

            AddLimitation(
                result,
                "스크립트 본문의 명령 및 참조 파일은 분석하지 않습니다.");
        }

        // 민감한 Property 값은 실행 경로 및 인자로 노출하지 않음
        if (result.ContainsSensitiveReference)
        {
            result.EstimatedExecutionPath = "";
            result.ExecutionPathType = "UNKNOWN";
            result.ReferencedResources.Clear();

            AddLimitation(
                result,
                "민감한 Property 참조의 실제 값은 경로 분석에 사용하지 않습니다.");

            AddStage(
                result,
                "SENSITIVE REFERENCE",
                "RUNTIME REQUIRED",
                "민감한 Property 참조가 포함되어 있습니다.");

            FinalizeStatus(result);

            return target;
        }

        // Type 50은 실제 Property 참조 결과만 명령줄 분석에 전달
        MsiFormattedStringResult? propertySource = null;

        if (result.PropertySource != null &&
            result.PropertySource.References.Count == 1 &&
            result.PropertySource.References[0].Kind ==
                MsiFormattedReferenceKind.Property)
        {
            propertySource = result.PropertySource;
        }

        // 기존 명령줄 분석 모듈 호출
        var command = CustomActionCommandLineAnalyzer.Analyze(
            target,
            result.FormattedTarget,
            propertySource);

        result.ExecutionResourceKind =
            command.ExecutionResourceKind;

        AddStage(
            result,
            "COMMAND LINE",
            command.Status,
            command.Reason);

        AddLimitation(
            result,
            command.AnalysisLimitation);

        // EXE 경로는 절대 경로 후보만 예상 실행 경로로 저장
        if (target.ActionKind == CustomActionKind.Exe)
        {
            result.ExecutionPathType =
                command.ExecutablePathType;

            result.EstimatedExecutionPath = "";

            if (command.Status == "ESTIMATED" &&
                command.ExecutablePathType == "ABSOLUTE")
            {
                result.EstimatedExecutionPath =
                    command.ExecutablePath;
            }

            // 명령줄 경로 자체의 오류 상태를 별도로 반영
            if (command.ExecutablePathType == "INVALID")
            {
                AddStage(
                    result,
                    "EXECUTABLE PATH",
                    "INVALID",
                    "실행 파일 경로 형식이 유효하지 않습니다.");
            }
            else if (command.ExecutablePathType == "UNSUPPORTED")
            {
                AddStage(
                    result,
                    "EXECUTABLE PATH",
                    "UNSUPPORTED",
                    "지원하지 않는 실행 파일 경로 형식입니다.");
            }
            else if (command.ExecutablePathType == "UNRESOLVED")
            {
                AddStage(
                    result,
                    "EXECUTABLE PATH",
                    "RUNTIME REQUIRED",
                    "실행 파일 경로에 미해석 표현식이 존재합니다.");
            }
        }

        // 명령줄 인자의 경로 후보만 수집
        if (command.Status == "ESTIMATED" ||
            command.Status == "RUNTIME REQUIRED")
        {
            result.ReferencedResources.AddRange(
                command.ReferencedResources);
        }

        if (result.ReferencedResources.Count > 0)
        {
            AddLimitation(
                result,
                "명령줄 인자의 경로 후보는 실제 파일 접근 증거가 아닙니다.");
        }

        FinalizeStatus(result);

        return target;
    }

    // 개별 분석 상태를 통합 상태로 종합
    private static void FinalizeStatus(
        CustomActionPathInfo result)
    {
        bool invalid = false;
        bool unsupported = false;
        bool unresolved = false;
        bool notAnalyzed = false;
        bool runtimeRequired = false;
        bool partial = false;

        foreach (var stage in result.Stages)
        {
            switch (stage.Status)
            {
                case "INVALID":
                case "INVALID REFERENCE":
                case "INVALID HIERARCHY":
                    invalid = true;
                    break;

                case "UNSUPPORTED":
                    unsupported = true;
                    break;

                case "UNRESOLVED":
                case "REFERENCE NOT FOUND":
                case "TABLE MISSING":
                case "AMBIGUOUS REFERENCE":
                case "MISSING DIRECTORY":
                case "MISSING FILE":
                case "MISSING COMPONENT":
                    unresolved = true;
                    break;

                case "NOT ANALYZED":
                case "ERROR":
                    notAnalyzed = true;
                    break;

                case "RUNTIME REQUIRED":
                case "NOT VERIFIED":
                case "REFERENCE REQUIRED":
                case "REDACTED":
                    runtimeRequired = true;
                    break;

                case "PARTIAL":
                    partial = true;
                    break;

                case "ANALYZED":
                case "ESTIMATED":
                case "RESOLVED":
                case "REFERENCE VERIFIED":
                case "LITERAL":
                case "NOT APPLICABLE":
                    break;

                default:
                    // 알 수 없는 상태를 성공으로 간주하지 않음
                    notAnalyzed = true;
                    break;
            }
        }

        // Formatted 내부의 개별 참조 실패도 확인
        InspectFormattedReferences(
            result.FormattedTarget,
            ref invalid,
            ref unsupported,
            ref unresolved);

        InspectFormattedReferences(
            result.PropertySource,
            ref invalid,
            ref unsupported,
            ref unresolved);

        bool hasPartialInformation =
            result.HasEstimatedExecutionPath ||
            result.HasEstimatedWorkingDirectory ||
            result.ReferencedResources.Count > 0;

        if (invalid)
        {
            Complete(
                result,
                CustomActionPathStatus.Invalid,
                "유효하지 않은 경로 또는 참조 분석 결과가 존재합니다.");
        }
        else if (unsupported)
        {
            Complete(
                result,
                CustomActionPathStatus.Unsupported,
                "현재 지원하지 않는 경로 해석 유형이 존재합니다.");
        }
        else if (unresolved)
        {
            Complete(
                result,
                CustomActionPathStatus.Unresolved,
                "필요한 MSI 내부 참조를 확정하지 못했습니다.");
        }
        else if (notAnalyzed)
        {
            Complete(
                result,
                hasPartialInformation
                    ? CustomActionPathStatus.Partial
                    : CustomActionPathStatus.NotAnalyzed,
                "일부 분석에 필요한 데이터 또는 분석 결과가 부족합니다.");
        }
        else if (partial)
        {
            Complete(
                result,
                CustomActionPathStatus.Partial,
                "일부 Formatted 참조 또는 경로 정보만 해석되었습니다.");
        }
        else if (runtimeRequired)
        {
            Complete(
                result,
                hasPartialInformation
                    ? CustomActionPathStatus.Partial
                    : CustomActionPathStatus.RuntimeRequired,
                "실행 시점에 확인해야 하는 경로 정보가 존재합니다.");
        }
        else if (result.HasEstimatedExecutionPath)
        {
            Complete(
                result,
                CustomActionPathStatus.Estimated,
                "정적 분석을 통해 예상 실행 리소스 경로를 확보했습니다.");
        }
        else
        {
            Complete(
                result,
                CustomActionPathStatus.RuntimeRequired,
                "실제 실행 리소스 경로를 확인해야 합니다.");
        }
    }

    // Formatted 문자열의 개별 참조 상태 확인
    private static void InspectFormattedReferences(
        MsiFormattedStringResult? formatted,
        ref bool invalid,
        ref bool unsupported,
        ref bool unresolved)
    {
        if (formatted == null)
        {
            return;
        }

        foreach (var reference in formatted.References)
        {
            switch (reference.Status)
            {
                case "INVALID":
                case "INVALID REFERENCE":
                    invalid = true;
                    break;

                case "UNSUPPORTED":
                    unsupported = true;
                    break;

                case "AMBIGUOUS REFERENCE":
                case "MISSING DIRECTORY":
                case "MISSING FILE":
                case "MISSING COMPONENT":
                case "UNRESOLVED":
                    unresolved = true;
                    break;
            }
        }
    }

    // 개별 분석 단계의 결과 보존
    private static void AddStage(
        CustomActionPathInfo result,
        string stage,
        string status,
        string reason)
    {
        result.Stages.Add(
            new CustomActionPathStageInfo
            {
                Stage = stage,
                Status = status,
                Reason = reason
            });
    }

    // 동일한 제한 사항의 중복 저장 방지
    private static void AddLimitation(
        CustomActionPathInfo result,
        string limitation)
    {
        if (!string.IsNullOrWhiteSpace(limitation) &&
            !result.Limitations.Contains(limitation))
        {
            result.Limitations.Add(limitation);
        }
    }

    // 정적 분석 완료 상태 기록
    private static void Complete(
        CustomActionPathInfo result,
        CustomActionPathStatus status,
        string reason)
    {
        result.Status = status;
        result.Reason = reason;

        // 정적 분석은 실제 실행 및 권한상승 검증을 수행하지 않음
        result.ActualResourceExistenceVerified = false;
        result.RuntimePathVerified = false;
        result.RuntimeExecutionVerified = false;
        result.RuntimeVerificationRequired =
            status != CustomActionPathStatus.NotApplicable;

        result.RiskAssessmentPerformed = false;
    }
}
