using System;
using System.Collections.Generic;
using System.IO;

namespace MSIRiskAnalyzer;

// Directory 참조 및 예상 경로 해석기
public static class MsiDirectoryReferenceResolver
{
    public static MsiDirectoryReferenceResult Resolve(
        string? directoryKey,
        List<MsiDirectoryInfo>? directories)
    {
        var result = new MsiDirectoryReferenceResult
        {
            DirectoryKey = directoryKey ?? ""
        };

        // 비어 있는 참조 식별자 처리
        if (string.IsNullOrWhiteSpace(directoryKey))
        {
            result.Status = "INVALID";
            result.Reason = "Directory 참조 키가 비어 있습니다.";
            return result;
        }

        // Directory 분석 결과가 없는 경우
        if (directories == null)
        {
            result.Status = "NOT ANALYZED";

            result.Reason =
                "Directory 분석 결과를 사용할 수 없습니다.";

            return result;
        }

        MsiDirectoryInfo? matchedDirectory = null;

        // MSI 식별자는 대소문자를 구분하여 조회
        foreach (var directory in directories)
        {
            if (!string.Equals(
                directory.Directory,
                directoryKey,
                StringComparison.Ordinal))
            {
                continue;
            }

            // 중복 식별자는 임의로 선택하지 않음
            if (matchedDirectory != null)
            {
                result.Status = "AMBIGUOUS REFERENCE";

                result.Reason =
                    "동일한 Directory 식별자가 중복되어 있습니다.";

                return result;
            }

            matchedDirectory = directory;
        }

        // Directory 참조 대상이 없는 경우
        if (matchedDirectory == null)
        {
            result.Status = "MISSING DIRECTORY";

            result.Reason =
                "참조하는 Directory 키가 존재하지 않습니다.";

            return result;
        }

        // 테이블 내부 참조 존재 확인
        result.ReferenceVerified = true;

        result.HierarchyStatus =
            matchedDirectory.HierarchyStatus;

        result.HierarchyPath =
            matchedDirectory.HierarchyPath;

        result.HierarchyDepth =
            matchedDirectory.HierarchyDepth;

        // Directory 계층 구조 검증
        if (matchedDirectory.HierarchyStatus != "RESOLVED")
        {
            result.Status = "INVALID";

            result.Reason =
                "유효한 Directory 계층 구조가 필요합니다.";

            return result;
        }

        // 기존 Directory 경로 분석 상태 재사용
        switch (matchedDirectory.TargetPathStatus)
        {
            case "RUNTIME REQUIRED":
            case "INVALID":
            case "UNSUPPORTED":
                result.Status =
                    matchedDirectory.TargetPathStatus;

                result.Reason =
                    matchedDirectory.TargetPathAnalysisReason;

                return result;

            case "ESTIMATED":
                break;

            default:
                result.Status = "NOT ANALYZED";

                result.Reason =
                    "Directory 예상 경로 분석 결과가 필요합니다.";

                return result;
        }

        string path =
            matchedDirectory.EstimatedTargetPath;

        // 예상 경로의 기본 형식 확인
        if (string.IsNullOrWhiteSpace(path) ||
            !Path.IsPathFullyQualified(path))
        {
            result.Status = "INVALID";

            result.Reason =
                "유효한 절대 경로 형식의 예상 경로가 필요합니다.";

            return result;
        }

        // 예상 경로만 보존하고 파일 시스템 접근은 수행하지 않음
        result.EstimatedPath = path;

        // Directory Property 치환 시 경로 구분자 유지
        result.EstimatedPathWithSeparator =
            Path.EndsInDirectorySeparator(path)
                ? path
                : path + Path.DirectorySeparatorChar;

        result.Status = "ESTIMATED";

        result.Reason =
            "Directory 테이블의 예상 설치 경로를 사용했습니다. " +
            "실제 런타임 경로 확인이 필요합니다.";

        return result;
    }

    // CustomAction Source의 Directory 참조 분석
    public static void AnalyzeSource(
        CustomActionTargetInfo action,
        List<MsiDirectoryInfo>? directories)
    {
        ArgumentNullException.ThrowIfNull(action);

        // 이전 분석 결과 초기화
        action.DirectorySourceReference = null;
        action.EstimatedWorkingDirectory = "";
        action.WorkingDirectoryRuntimeVerificationRequired = true;

        // Directory Source 유형만 처리
        if (action.SourceKind !=
            CustomActionSourceKind.Directory)
        {
            return;
        }

        action.SourceReferenceVerified = false;

        var reference = Resolve(
            action.SourceReference,
            directories);

        action.DirectorySourceReference = reference;

        action.SourceReferenceVerified =
            reference.ReferenceVerified;

        // Type 34의 Source는 작업 디렉터리로 해석
        // Type 35는 디렉터리 설정 대상이므로 구분
        if (action.BaseType == 34 &&
            action.AnalysisStatus ==
                CustomActionTargetAnalysisStatus.Analyzed &&
            reference.Status == "ESTIMATED")
        {
            action.EstimatedWorkingDirectory =
                reference.EstimatedPath;
        }
    }
}
