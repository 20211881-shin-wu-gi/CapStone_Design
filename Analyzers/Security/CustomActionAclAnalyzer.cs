using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// CustomAction 단위 통합 ACL 분석기
public static class CustomActionAclAnalyzer
{
    public static CustomActionAclAnalysisResult Analyze(
        CustomActionTargetInfo? target,
        bool isElevatedCandidate = false)
    {
        return Analyze(target, isElevatedCandidate, null);
    }

    // 기존 위험 분석에서 확보한 경로를 내부 보조 근거로 사용
    internal static CustomActionAclAnalysisResult Analyze(
        CustomActionTargetInfo? target,
        bool isElevatedCandidate,
        string? legacyValidatedFilePath)
    {
        var result = new CustomActionAclAnalysisResult
        {
            IsElevatedCandidate = isElevatedCandidate
        };

        if (target == null)
        {
            result.Status =
                CustomActionAclAnalysisStatus.Invalid;

            result.Reason = "CustomAction 분석 정보가 없습니다.";

            return result;
        }

        result.ActionName = target.ActionName;
        result.OriginalType = target.OriginalType;
        result.BaseType = target.BaseType;
        result.IsExecutionAction = target.IsExecutionAction;

        if (!target.IsExecutionAction)
        {
            result.Status =
                CustomActionAclAnalysisStatus.NotApplicable;

            result.Reason = "실행형 CustomAction이 아닙니다.";

            return result;
        }

        // 정적 분석은 실제 실행 검증을 대체하지 않음
        result.Limitations.Add(
            "정적 경로 후보에 대한 현재 파일 시스템 분석입니다.");

        result.Limitations.Add(
            "실제 실행 경로 및 비인가 권한상승은 검증하지 않습니다.");

        try
        {
            var candidates =
                CustomActionAclTargetSelector.Select(target);

            result.TargetSelectionPerformed = true;

            result.ContainsSensitiveReference =
                candidates.Any(candidate =>
                    candidate.Status ==
                        CustomActionAclTargetStatus.SensitiveRestricted);

            // 민감한 참조는 파일 시스템 분석을 수행하지 않음
            if (result.ContainsSensitiveReference)
            {
                foreach (var candidate in candidates.Where(c =>
                    c.Status ==
                        CustomActionAclTargetStatus.SensitiveRestricted))
                {
                    result.Targets.Add(new CustomActionAclTargetResult
                    {
                        Candidate = candidate,
                        Status =
                            CustomActionAclInspectionStatus.SensitiveRestricted,
                        Reason = "민감한 참조로 분석이 제한되었습니다."
                    });
                }

                result.Status =
                    CustomActionAclAnalysisStatus.SensitiveRestricted;

                result.Reason = "민감한 경로 분석 제한";

                return result;
            }

            // 기존 분석에서 확인한 파일 경로를 보조 후보로 검토
            // 원본 명령줄 해석 결과는 변경하지 않음
            if (isElevatedCandidate &&
                target.BaseType == 34 &&
                !string.IsNullOrWhiteSpace(legacyValidatedFilePath))
            {
                var supplemental =
                    CustomActionAclTargetSelector.Evaluate(
                        target.ActionName,
                        legacyValidatedFilePath,
                        CustomActionAclTargetRole.ReferencedResource,
                        AclObjectKind.File);

                bool duplicate = candidates.Any(candidate =>
                    candidate.Status ==
                        CustomActionAclTargetStatus.Candidate &&
                    string.Equals(
                        candidate.Path,
                        supplemental.Path,
                        StringComparison.OrdinalIgnoreCase) &&
                    candidate.ExpectedObjectKind == AclObjectKind.File);

                if (supplemental.Status ==
                        CustomActionAclTargetStatus.Candidate &&
                    !duplicate)
                {
                    supplemental.Reason =
                        "기존 위험 분석의 안전성 검사를 통과한 보조 파일 경로입니다.";

                    candidates.Add(supplemental);

                    result.Limitations.Add(
                        "기존 위험 분석에서 확인한 파일 경로를 보조 후보로 사용했습니다.");

                    result.Limitations.Add(
                        "보조 후보는 실제 MSI 실행 경로의 검증 결과가 아닙니다.");
                }
            }

            if (candidates.Count == 0)
            {
                result.Status =
                    CustomActionAclAnalysisStatus.NoEligibleTargets;

                result.Reason = "선정된 ACL 분석 대상이 없습니다.";

                return result;
            }

            // 개별 대상의 분석 결과 수집
            foreach (var candidate in candidates)
            {
                result.Targets.Add(AnalyzeTarget(candidate));
            }

            // 하위 분석에서 변경이 보고된 경우 정상 완료 처리 금지
            if (result.ModificationReported ||
                result.RiskVerdictChangeReported)
            {
                result.Status =
                    CustomActionAclAnalysisStatus.Failed;

                result.Reason = "분석 안전성 상태를 추가 확인해야 합니다.";

                return result;
            }

            // 전체 분석 상태는 하위 근거를 기준으로 결정
            if (result.EligibleTargetCount == 0)
            {
                result.Status =
                    CustomActionAclAnalysisStatus.NoEligibleTargets;

                result.Reason =
                    "실제 파일 시스템 분석에 적합한 후보가 없습니다.";
            }
            else if (result.FailedTargetCount ==
                     result.TotalTargetCount)
            {
                result.Status =
                    CustomActionAclAnalysisStatus.Failed;

                result.Reason = "모든 대상의 분석이 실패했습니다.";
            }
            else if (result.CompletedTargetCount ==
                     result.TotalTargetCount)
            {
                result.Status =
                    CustomActionAclAnalysisStatus.Completed;

                result.Reason = "모든 대상의 분석이 완료되었습니다.";
            }
            else
            {
                result.Status =
                    CustomActionAclAnalysisStatus.Partial;

                result.Reason =
                    "일부 분석 근거 또는 실행 시점 검증이 필요합니다.";
            }

            return result;
        }
        catch (Exception ex)
        {
            result.Status =
                CustomActionAclAnalysisStatus.Failed;

            result.Reason = "통합 ACL 분석 중 오류가 발생했습니다.";

            // 예외 메시지에 포함될 수 있는 경로 노출 방지
            result.Errors.Add(ex.GetType().Name);

            return result;
        }
    }

    // 개별 CustomAction 경로 후보 분석
    public static CustomActionAclTargetResult AnalyzeTarget(
        CustomActionAclTargetCandidate? candidate)
    {
        var result = new CustomActionAclTargetResult
        {
            Candidate = candidate
        };

        if (candidate == null)
        {
            result.Status =
                CustomActionAclInspectionStatus.Invalid;

            result.Reason = "분석 대상 정보가 없습니다.";

            return result;
        }

        // 선정 단계의 제한 상태 유지
        if (candidate.Status !=
            CustomActionAclTargetStatus.Candidate)
        {
            result.Status = candidate.Status switch
            {
                CustomActionAclTargetStatus.RuntimeRequired =>
                    CustomActionAclInspectionStatus.RuntimeRequired,

                CustomActionAclTargetStatus.Unsupported =>
                    CustomActionAclInspectionStatus.Unsupported,

                CustomActionAclTargetStatus.SensitiveRestricted =>
                    CustomActionAclInspectionStatus.SensitiveRestricted,

                _ => CustomActionAclInspectionStatus.Invalid
            };

            result.Reason = candidate.Reason;

            return result;
        }

        try
        {
            // 외부에서 생성한 후보도 경로 형식을 다시 검사
            var validated =
                CustomActionAclTargetSelector.Evaluate(
                    candidate.ActionName,
                    candidate.Path,
                    candidate.Role,
                    candidate.ExpectedObjectKind);

            if (validated.Status !=
                CustomActionAclTargetStatus.Candidate)
            {
                result.Status = validated.Status switch
                {
                    CustomActionAclTargetStatus.RuntimeRequired =>
                        CustomActionAclInspectionStatus.RuntimeRequired,

                    CustomActionAclTargetStatus.Unsupported =>
                        CustomActionAclInspectionStatus.Unsupported,

                    _ => CustomActionAclInspectionStatus.Invalid
                };

                result.Reason = validated.Reason;

                return result;
            }

            // 잘못된 객체 유형 값 제외
            if (candidate.ExpectedObjectKind.HasValue &&
                !Enum.IsDefined(candidate.ExpectedObjectKind.Value))
            {
                result.Status =
                    CustomActionAclInspectionStatus.Invalid;

                result.Reason = "유효하지 않은 객체 유형입니다.";

                return result;
            }

            string path = validated.Path;

            // Windows 예약 장치 이름 검사
            if (ContainsReservedDeviceName(path))
            {
                result.Status =
                    CustomActionAclInspectionStatus.Unsupported;

                result.Reason = "예약 장치 이름은 지원하지 않습니다.";

                return result;
            }

            // 로컬 고정 드라이브만 분석
            string? root = Path.GetPathRoot(path);

            if (string.IsNullOrWhiteSpace(root))
            {
                result.Status =
                    CustomActionAclInspectionStatus.Invalid;

                result.Reason = "드라이브 루트를 확인할 수 없습니다.";

                return result;
            }

            var drive = new DriveInfo(root);

            if (drive.DriveType != DriveType.Fixed)
            {
                result.Status =
                    CustomActionAclInspectionStatus.Unsupported;

                result.Reason = "로컬 고정 드라이브만 지원합니다.";

                return result;
            }

            // 루트부터 대상까지 순차 검사하여 재분석 지점 제외
            FileAttributes attributes =
                ValidatePathComponents(path, root);

            result.PathValidated = true;
            result.ObjectExistenceVerified = true;
            result.InspectedPath = path;

            var actualKind =
                (attributes & FileAttributes.Directory) != 0
                    ? AclObjectKind.Directory
                    : AclObjectKind.File;

            result.ActualObjectKind = actualKind;

            // 예상 객체 유형과 실제 객체 유형 비교
            if (candidate.ExpectedObjectKind.HasValue &&
                candidate.ExpectedObjectKind.Value != actualKind)
            {
                result.Status =
                    CustomActionAclInspectionStatus.Invalid;

                result.Reason =
                    "예상 객체 유형과 실제 객체 유형이 다릅니다.";

                return result;
            }

            result.ObjectKindVerified = true;

            // 파일과 디렉터리별 정적 ACL 분석
            if (actualKind == AclObjectKind.File)
            {
                result.PathResult =
                    AclPathAnalyzer.AnalyzeFilePath(path);

                result.PermissionResult =
                    result.PathResult.TargetFileResult;

                result.ModificationResult =
                    AclModificationAnalyzer.Analyze(
                        result.PathResult);
            }
            else
            {
                result.PermissionResult =
                    AclPermissionAnalyzer.AnalyzeDirectory(path);

                result.Limitations.Add(
                    "디렉터리 자체의 상위 경로 및 삭제·교체 통합 분석은 미수행 상태입니다.");
            }

            result.StaticAclAnalysisPerformed =
                result.PermissionResult != null;

            if (result.PermissionResult == null)
            {
                result.Status =
                    CustomActionAclInspectionStatus.Partial;

                result.Reason = "정적 ACL 결과를 확보하지 못했습니다.";

                return result;
            }

            // 정적 ACL 분석이 완료되지 않은 경우 실제 접근 검사 보류
            if (result.PermissionResult.Status !=
                AclPermissionAnalysisStatus.Completed)
            {
                result.Status =
                    result.PermissionResult.Status switch
                    {
                        AclPermissionAnalysisStatus.AccessRestricted =>
                            CustomActionAclInspectionStatus.AccessRestricted,

                        AclPermissionAnalysisStatus.NotFound =>
                            CustomActionAclInspectionStatus.NotFound,

                        AclPermissionAnalysisStatus.Unsupported =>
                            CustomActionAclInspectionStatus.Unsupported,

                        AclPermissionAnalysisStatus.Invalid =>
                            CustomActionAclInspectionStatus.Invalid,

                        AclPermissionAnalysisStatus.Failed =>
                            CustomActionAclInspectionStatus.Failed,

                        _ => CustomActionAclInspectionStatus.Partial
                    };

                result.Reason =
                    "정적 ACL 분석이 완료되지 않아 후속 검사를 보류합니다.";

                return result;
            }

            // 사용자 및 SID 분석
            result.PrincipalResult =
                AclPrincipalAnalyzer.Analyze(
                    result.PermissionResult);

            // Allow 및 Deny 충돌 분석
            result.ConflictResult =
                AclConflictAnalyzer.Analyze(
                    result.PermissionResult);

            // 기존 비파괴적 실제 접근 분석 모듈 재사용
            result.EffectiveAccessResult =
                actualKind == AclObjectKind.File
                    ? DetailedEffectiveAccessAnalyzer.AnalyzeFile(path)
                    : DetailedEffectiveAccessAnalyzer.AnalyzeDirectory(path);

            result.EffectiveAccessAnalysisPerformed = true;

            // 동일한 정적 ACL 결과와 실제 접근 결과 비교
            result.ComparisonResult =
                AclAccessComparisonAnalyzer.Compare(
                    result.PermissionResult,
                    result.EffectiveAccessResult);

            result.ComparisonPerformed = true;

            // 하위 결과에 기록된 안전성 상태 확인
            if (result.ModificationReported ||
                result.RiskVerdictChangeReported)
            {
                result.Status =
                    CustomActionAclInspectionStatus.Failed;

                result.Reason = "분석 안전성 상태를 확인해야 합니다.";

                return result;
            }

            if (result.ComparisonResult.Status ==
                    AclAccessComparisonStatus.Invalid ||
                result.ComparisonResult.Status ==
                    AclAccessComparisonStatus.Failed)
            {
                result.Status =
                    CustomActionAclInspectionStatus.Failed;

                result.Reason = "정적 ACL과 실제 접근 근거 비교 실패";

                return result;
            }

            // 실제 객체 동일성 및 실행 경로는 검증하지 않음
            result.Limitations.Add(
                "경로 검사와 ACL 조회 사이의 객체 동일성은 보장하지 않습니다.");

            result.Limitations.Add(
                "실제 실행 경로와 권한상승 여부는 미검증 상태입니다.");

            result.Limitations.Add(
                "개별 권한 전체 및 실제 삭제·교체 가능성은 검증하지 않습니다.");

            // 현재 검사 범위에서는 부분 분석으로 유지
            result.Status =
                CustomActionAclInspectionStatus.Partial;

            result.Reason =
                "ACL 분석 및 접근 비교를 수행했으며 추가 검증이 필요합니다.";

            return result;
        }
        catch (UnauthorizedAccessException)
        {
            result.Status =
                CustomActionAclInspectionStatus.AccessRestricted;

            result.Reason = "분석 대상에 대한 접근이 제한되었습니다.";
        }
        catch (FileNotFoundException)
        {
            result.Status =
                CustomActionAclInspectionStatus.NotFound;

            result.Reason = "분석 대상 파일이 존재하지 않습니다.";
        }
        catch (DirectoryNotFoundException)
        {
            result.Status =
                CustomActionAclInspectionStatus.NotFound;

            result.Reason = "분석 대상 디렉터리가 존재하지 않습니다.";
        }
        catch (NotSupportedException)
        {
            result.Status =
                CustomActionAclInspectionStatus.Unsupported;

            result.Reason = "지원하지 않는 경로 또는 객체입니다.";
        }
        catch (ArgumentException)
        {
            result.Status =
                CustomActionAclInspectionStatus.Invalid;

            result.Reason = "유효하지 않은 경로 또는 분석 정보입니다.";
        }
        catch (Exception ex)
        {
            result.Status =
                CustomActionAclInspectionStatus.Failed;

            result.Reason = "개별 ACL 분석 중 오류가 발생했습니다.";

            result.Errors.Add(ex.GetType().Name);
        }

        return result;
    }

    // 루트부터 각 경로 구성 요소의 속성을 순차적으로 검사
    private static FileAttributes ValidatePathComponents(
        string path,
        string root)
    {
        string current = root;

        FileAttributes attributes =
            File.GetAttributes(current);

        EnsureSupportedAttributes(attributes);

        string relative = path.Substring(root.Length);

        var segments = relative.Split(
            '\\',
            StringSplitOptions.RemoveEmptyEntries);

        for (int i = 0; i < segments.Length; i++)
        {
            current = Path.Combine(current, segments[i]);

            attributes = File.GetAttributes(current);

            EnsureSupportedAttributes(attributes);

            // 마지막 요소 이전에는 디렉터리만 허용
            if (i < segments.Length - 1 &&
                (attributes & FileAttributes.Directory) == 0)
            {
                throw new ArgumentException(
                    "잘못된 상위 경로 유형");
            }
        }

        return attributes;
    }

    // 심볼릭 링크 및 Junction 등 재분석 지점 제외
    private static void EnsureSupportedAttributes(
        FileAttributes attributes)
    {
        if ((attributes & FileAttributes.ReparsePoint) != 0 ||
            (attributes & FileAttributes.Device) != 0)
        {
            throw new NotSupportedException(
                "지원하지 않는 파일 시스템 객체");
        }
    }

    // 예약 장치 이름이 포함된 경로 검사
    private static bool ContainsReservedDeviceName(string path)
    {
        string? root = Path.GetPathRoot(path);

        if (string.IsNullOrEmpty(root))
        {
            return true;
        }

        var segments = path.Substring(root.Length).Split(
            '\\',
            StringSplitOptions.RemoveEmptyEntries);

        foreach (string segment in segments)
        {
            string name = segment.Split('.')[0]
                .TrimEnd(' ', '.')
                .ToUpperInvariant();

            if (name is "CON" or "PRN" or "AUX" or "NUL" or
                "CONIN$" or "CONOUT$")
            {
                return true;
            }

            if (name.Length == 4 &&
                (name.StartsWith("COM", StringComparison.Ordinal) ||
                 name.StartsWith("LPT", StringComparison.Ordinal)) &&
                ("0123456789¹²³".Contains(name[3])))
            {
                return true;
            }
        }

        return false;
    }
}
