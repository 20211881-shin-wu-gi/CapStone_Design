using System;
using System.Collections.Generic;
using System.IO;

namespace MSIRiskAnalyzer;

// 기존 File 및 Component 분석 결과를 활용하는 참조 해석기
public static class MsiFileReferenceResolver
{
    // File 식별 키 기반 참조 분석
    public static MsiFileReferenceResult ResolveFile(
        string? fileKey,
        List<MsiFileInfo>? files,
        bool shortPathRequested = false)
    {
        var result = new MsiFileReferenceResult
        {
            ReferenceKey = fileKey ?? "",
            ReferenceKind = shortPathRequested
                ? "SHORT FILE"
                : "FILE",

            ShortPathRequested = shortPathRequested
        };

        if (string.IsNullOrWhiteSpace(fileKey))
        {
            return SetResult(
                result,
                "INVALID",
                "File 참조 키가 비어 있습니다.");
        }

        if (files == null)
        {
            return SetResult(
                result,
                "NOT ANALYZED",
                "File 분석 결과를 사용할 수 없습니다.");
        }

        MsiFileInfo? matchedFile = null;

        // File 식별자는 대소문자를 구분하여 조회
        foreach (var file in files)
        {
            if (!string.Equals(
                file.File,
                fileKey,
                StringComparison.Ordinal))
            {
                continue;
            }

            // 중복된 File 키는 임의로 선택하지 않음
            if (matchedFile != null)
            {
                return SetResult(
                    result,
                    "AMBIGUOUS REFERENCE",
                    "동일한 File 키가 중복되어 있습니다.");
            }

            matchedFile = file;
        }

        if (matchedFile == null)
        {
            return SetResult(
                result,
                "MISSING FILE",
                "참조 대상 File 키를 찾을 수 없습니다.");
        }

        // File 테이블 내부 참조 관계 확인
        result.ReferenceVerified = true;
        result.FileKey = matchedFile.File;
        result.ComponentKey = matchedFile.ComponentKey;
        result.DirectoryKey = matchedFile.DirectoryKey;

        result.ComponentReferenceStatus =
            matchedFile.ComponentReferenceStatus;

        result.DirectoryReferenceStatus =
            matchedFile.DirectoryReferenceStatus;

        // Component 및 Directory 참조 상태 검증
        if (matchedFile.ComponentReferenceStatus == "NOT ANALYZED" ||
            matchedFile.DirectoryReferenceStatus == "NOT ANALYZED")
        {
            return SetResult(
                result,
                "NOT ANALYZED",
                "Component 또는 Directory 분석 결과가 필요합니다.");
        }

        if (matchedFile.ComponentReferenceStatus != "RESOLVED" ||
            matchedFile.DirectoryReferenceStatus != "RESOLVED")
        {
            return SetResult(
                result,
                "INVALID",
                "유효한 Component 및 Directory 참조가 필요합니다.");
        }

        // 기존 File 경로 분석 상태 재사용
        if (matchedFile.TargetPathStatus != "ESTIMATED")
        {
            return ApplyPathStatus(
                result,
                matchedFile.TargetPathStatus,
                matchedFile.TargetPathAnalysisReason);
        }

        string path = matchedFile.EstimatedTargetPath;

        if (!IsQualifiedPath(path))
        {
            return SetResult(
                result,
                "INVALID",
                "유효한 예상 설치 파일 경로가 필요합니다.");
        }

        // 실제 짧은 경로는 설치 시점의 정보가 필요
        if (shortPathRequested)
        {
            return SetResult(
                result,
                "RUNTIME REQUIRED",
                "실제 짧은 파일 경로는 런타임 확인이 필요합니다.");
        }

        result.EstimatedPath = path;
        result.FormattedValue = path;

        return SetResult(
            result,
            "ESTIMATED",
            "File 테이블의 예상 설치 파일 경로를 사용했습니다.");
    }

    // Component 식별 키 기반 디렉터리 참조 분석
    public static MsiFileReferenceResult ResolveComponent(
        string? componentKey,
        List<MsiComponentInfo>? components)
    {
        var result = new MsiFileReferenceResult
        {
            ReferenceKey = componentKey ?? "",
            ReferenceKind = "COMPONENT"
        };

        if (string.IsNullOrWhiteSpace(componentKey))
        {
            return SetResult(
                result,
                "INVALID",
                "Component 참조 키가 비어 있습니다.");
        }

        if (components == null)
        {
            return SetResult(
                result,
                "NOT ANALYZED",
                "Component 분석 결과를 사용할 수 없습니다.");
        }

        MsiComponentInfo? matchedComponent = null;

        // Component 식별 키를 대소문자 구분하여 조회
        foreach (var component in components)
        {
            if (!string.Equals(
                component.Component,
                componentKey,
                StringComparison.Ordinal))
            {
                continue;
            }

            if (matchedComponent != null)
            {
                return SetResult(
                    result,
                    "AMBIGUOUS REFERENCE",
                    "동일한 Component 키가 중복되어 있습니다.");
            }

            matchedComponent = component;
        }

        if (matchedComponent == null)
        {
            return SetResult(
                result,
                "MISSING COMPONENT",
                "참조 대상 Component 키를 찾을 수 없습니다.");
        }

        // Component 테이블 내부 참조 관계 확인
        result.ReferenceVerified = true;
        result.ComponentKey = matchedComponent.Component;
        result.DirectoryKey = matchedComponent.DirectoryKey;

        result.ComponentReferenceStatus = "RESOLVED";

        result.DirectoryReferenceStatus =
            matchedComponent.DirectoryReferenceStatus;

        if (matchedComponent.DirectoryReferenceStatus ==
            "NOT ANALYZED")
        {
            return SetResult(
                result,
                "NOT ANALYZED",
                "Directory 분석 결과가 필요합니다.");
        }

        if (matchedComponent.DirectoryReferenceStatus != "RESOLVED")
        {
            return SetResult(
                result,
                "INVALID",
                "유효한 Directory 참조 관계가 필요합니다.");
        }

        // Component 속성이 유효하지 않으면 경로 확정 금지
        if (matchedComponent.AttributesStatus == "INVALID")
        {
            return SetResult(
                result,
                "INVALID",
                "Component 속성 분석 결과가 유효하지 않습니다.");
        }

        // 설치 위치에 따라 원본 경로가 사용될 가능성
        if (matchedComponent.IsSourceOnly ||
            matchedComponent.IsOptional)
        {
            return SetResult(
                result,
                "RUNTIME REQUIRED",
                "Component의 실제 설치 상태 및 위치 확인이 필요합니다.");
        }

        if (matchedComponent.TargetPathStatus != "ESTIMATED")
        {
            return ApplyPathStatus(
                result,
                matchedComponent.TargetPathStatus,
                matchedComponent.TargetPathAnalysisReason);
        }

        string path = matchedComponent.EstimatedTargetPath;

        if (!IsQualifiedPath(path))
        {
            return SetResult(
                result,
                "INVALID",
                "유효한 예상 Component 디렉터리 경로가 필요합니다.");
        }

        result.EstimatedPath = path;

        // Component 참조 문자열은 디렉터리 구분자를 유지
        result.FormattedValue =
            Path.EndsInDirectorySeparator(path)
                ? path
                : path + Path.DirectorySeparatorChar;

        return SetResult(
            result,
            "ESTIMATED",
            "Component의 예상 설치 디렉터리 경로를 사용했습니다.");
    }

    // CustomAction Source의 File 참조 분석
    public static void AnalyzeSource(
        CustomActionTargetInfo action,
        List<MsiFileInfo>? files)
    {
        ArgumentNullException.ThrowIfNull(action);

        // 이전 분석 결과 초기화
        action.FileSourceReference = null;
        action.EstimatedSourceFilePath = "";
        action.SourceFileRuntimeVerificationRequired = true;

        // File Source 유형만 처리
        if (action.SourceKind != CustomActionSourceKind.File)
        {
            return;
        }

        action.SourceReferenceVerified = false;

        var reference = ResolveFile(
            action.SourceReference,
            files);

        action.FileSourceReference = reference;

        action.SourceReferenceVerified =
            reference.ReferenceVerified;

        // 유효한 CustomAction 분석 결과에만 예상 경로 연결
        if (action.AnalysisStatus ==
                CustomActionTargetAnalysisStatus.Analyzed &&
            reference.Status == "ESTIMATED")
        {
            action.EstimatedSourceFilePath =
                reference.EstimatedPath;
        }
    }

    // 기존 경로 분석 상태 전달
    private static MsiFileReferenceResult ApplyPathStatus(
        MsiFileReferenceResult result,
        string status,
        string reason)
    {
        switch (status)
        {
            case "RUNTIME REQUIRED":
            case "INVALID":
            case "UNSUPPORTED":
                return SetResult(result, status, reason);

            default:
                return SetResult(
                    result,
                    "NOT ANALYZED",
                    "기존 예상 경로 분석 결과가 필요합니다.");
        }
    }

    // 경로 형식만 확인하며 파일 시스템에는 접근하지 않음
    private static bool IsQualifiedPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        return Path.IsPathFullyQualified(path);
    }

    // 참조 해석 상태 및 분석 이유 기록
    private static MsiFileReferenceResult SetResult(
        MsiFileReferenceResult result,
        string status,
        string reason)
    {
        result.Status = status;
        result.Reason = reason;

        if (status != "ESTIMATED")
        {
            result.EstimatedPath = "";
            result.FormattedValue = "";
        }

        result.ActualResourceExistenceVerified = false;
        result.RuntimePathVerified = false;
        result.RuntimeVerificationRequired = true;

        return result;
    }
}
