using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// MSI Formatted 문자열의 제한적 정적 해석기
public static class MsiFormattedStringResolver
{
    private static readonly Regex IdentifierPattern = new(
        @"\A[A-Za-z_][A-Za-z0-9_.]*\z",
        RegexOptions.CultureInvariant);

    public static MsiFormattedStringResult Resolve(
        string? value,
        List<MsiPropertyInfo>? properties = null,
        List<MsiDirectoryInfo>? directories = null,
        List<MsiFileInfo>? files = null,
        List<MsiComponentInfo>? components = null)
    {
        string original = value ?? "";

        var result = new MsiFormattedStringResult
        {
            OriginalValue = original,
            ResolvedValue = original,
            RuntimeValueVerified = false
        };

        var propertyMap =
            new Dictionary<string, MsiPropertyInfo>(
                StringComparer.Ordinal);

        var duplicateNames =
            new HashSet<string>(StringComparer.Ordinal);

        // Property 식별자는 대소문자를 구분
        if (properties != null)
        {
            foreach (var property in properties)
            {
                if (!propertyMap.TryAdd(
                    property.Property, property))
                {
                    duplicateNames.Add(property.Property);
                }
            }
        }

        var output = new StringBuilder();

        bool invalid = false;
        bool unsupported = false;

        int index = 0;

        while (index < original.Length)
        {
            char current = original[index];

            // 조건부 중괄호 표현식은 현재 지원하지 않음
            if (current == '{' || current == '}')
            {
                unsupported = true;
                output.Append(current);
                index++;
                continue;
            }

            // 일반 문자열 처리
            if (current != '[')
            {
                if (current == ']')
                {
                    invalid = true;
                }

                output.Append(current);
                index++;
                continue;
            }

            int endIndex;

            // 이스케이프 표현식은 닫는 괄호 위치를 별도 처리
            if (index + 3 < original.Length &&
                original[index + 1] == '\\' &&
                original[index + 3] == ']')
            {
                endIndex = index + 3;
            }
            else
            {
                endIndex = original.IndexOf(']', index + 1);
            }

            // 닫는 괄호가 없는 경우 원본 보존
            if (endIndex < 0)
            {
                invalid = true;
                output.Append(original.Substring(index));
                break;
            }

            string token = original.Substring(
                index,
                endIndex - index + 1);

            string content = token.Substring(
                1,
                token.Length - 2);

            // 중첩 표현식은 임의로 해석하지 않음
            if (content.Contains('[') &&
                !(content.Length == 2 && content[0] == '\\'))
            {
                unsupported = true;
                output.Append(original.Substring(index));
                break;
            }

            var reference = new MsiFormattedReferenceInfo
            {
                OriginalToken = token,
                StartIndex = index,
                Length = token.Length
            };

            AnalyzeReference(
                reference,
                content,
                propertyMap,
                duplicateNames,
                directories,
                files,
                components);

            result.References.Add(reference);

            if (reference.IsSensitive)
            {
                result.ContainsSensitiveReference = true;
            }

            if (reference.Status == "INVALID")
            {
                invalid = true;
            }

            if (reference.Status == "UNSUPPORTED")
            {
                unsupported = true;
            }

            // 해석되지 않은 표현식은 원본 그대로 유지
            output.Append(
                reference.IsResolved
                    ? reference.ResolvedValue
                    : reference.OriginalToken);

            index = endIndex + 1;
        }

        // 복합 문법 및 잘못된 표현식은 부분 치환 결과를 사용하지 않음
        if (unsupported)
        {
            result.Status = "UNSUPPORTED";

            result.Reason =
                "현재 지원하지 않는 복합 Formatted 표현식이 존재합니다.";

            return result;
        }

        if (invalid)
        {
            result.Status = "INVALID";

            result.Reason =
                "잘못된 참조 표현식이 존재합니다.";

            return result;
        }

        result.ResolvedValue = output.ToString();

        // 참조 표현식이 없는 일반 문자열
        if (result.TotalReferences == 0)
        {
            result.Status = "LITERAL";

            result.Reason =
                "Formatted 참조 표현식이 없는 일반 문자열입니다.";

            return result;
        }

        // 전체 참조의 정적 해석 완료
        if (result.UnresolvedReferences == 0)
        {
            result.Status = "ESTIMATED";

            result.Reason =
                "지원하는 참조 표현식을 정적으로 해석했습니다.";

            return result;
        }

        // 일부 참조만 해석한 경우
        if (result.ResolvedReferences > 0)
        {
            result.Status = "PARTIAL";

            result.Reason =
                "일부 참조만 정적으로 해석했습니다. " +
                "나머지 참조는 추가 분석이 필요합니다.";

            return result;
        }

        result.Status = "RUNTIME REQUIRED";

        result.Reason =
            "참조 표현식의 추가 정보 또는 런타임 확인이 필요합니다.";

        return result;
    }

    // 개별 참조 표현식 분석
    private static void AnalyzeReference(
        MsiFormattedReferenceInfo reference,
        string content,
        Dictionary<string, MsiPropertyInfo> properties,
        HashSet<string> duplicateNames,
        List<MsiDirectoryInfo>? directories,
        List<MsiFileInfo>? files,
        List<MsiComponentInfo>? components)
    {
        // 빈 참조는 별도로 처리
        if (content.Length == 0)
        {
            reference.Status = "UNSUPPORTED";
            reference.Reason = "빈 참조 표현식입니다.";
            return;
        }

        // 이스케이프 문자 해석
        if (content[0] == '\\')
        {
            reference.Kind =
                MsiFormattedReferenceKind.EscapedCharacter;

            if (content.Length != 2)
            {
                reference.Status = "UNSUPPORTED";

                reference.Reason =
                    "지원하지 않는 이스케이프 형식입니다.";

                return;
            }

            reference.ReferenceKey =
                content.Substring(1);

            reference.ResolvedValue =
                content.Substring(1);

            reference.IsResolved = true;
            reference.RuntimeVerificationRequired = false;
            reference.Status = "RESOLVED";
            reference.Reason = "이스케이프 문자를 해석했습니다.";

            return;
        }

        // NULL 문자 표현식은 실제 경로 문자열에 삽입하지 않음
        if (content == "~")
        {
            reference.Kind =
                MsiFormattedReferenceKind.NullCharacter;

            reference.Status = "UNSUPPORTED";

            reference.Reason =
                "NULL 문자 표현식은 현재 경로 분석에서 지원하지 않습니다.";

            return;
        }

        // 접두 문자에 따라 참조 유형 분류
        switch (content[0])
        {
            case '#':
                reference.Kind =
                    MsiFormattedReferenceKind.File;
                break;

            case '!':
                reference.Kind =
                    MsiFormattedReferenceKind.ShortFile;
                break;

            case '$':
                reference.Kind =
                    MsiFormattedReferenceKind.Component;
                break;

            case '%':
                reference.Kind =
                    MsiFormattedReferenceKind.EnvironmentVariable;
                break;

            default:
                reference.Kind =
                    MsiFormattedReferenceKind.Property;
                break;
        }

        reference.ReferenceKey =
            reference.Kind == MsiFormattedReferenceKind.Property
                ? content
                : content.Substring(1);

        // 환경변수는 분석 PC의 값으로 임의 치환하지 않음
        if (reference.Kind ==
            MsiFormattedReferenceKind.EnvironmentVariable)
        {
            reference.Status = "RUNTIME REQUIRED";

            reference.Reason =
                "실제 설치 환경의 환경변수 확인이 필요합니다.";

            return;
        }

        // 참조 식별자 형식 검증
        if (!IdentifierPattern.IsMatch(reference.ReferenceKey))
        {
            reference.Status = "INVALID";

            reference.Reason =
                "유효하지 않은 참조 식별자입니다.";

            return;
        }

        // File 및 Component 참조 해석
        if (reference.Kind == MsiFormattedReferenceKind.File ||
            reference.Kind == MsiFormattedReferenceKind.ShortFile ||
            reference.Kind == MsiFormattedReferenceKind.Component)
        {
            MsiFileReferenceResult pathResult;

            if (reference.Kind == MsiFormattedReferenceKind.Component)
            {
                pathResult =
                    MsiFileReferenceResolver.ResolveComponent(
                        reference.ReferenceKey,
                        components);
            }
            else
            {
                pathResult =
                    MsiFileReferenceResolver.ResolveFile(
                        reference.ReferenceKey,
                        files,
                        reference.Kind ==
                            MsiFormattedReferenceKind.ShortFile);
            }

            reference.Status = pathResult.Status;
            reference.Reason = pathResult.Reason;

            if (pathResult.Status == "ESTIMATED")
            {
                reference.ResolvedValue =
                    pathResult.FormattedValue;

                reference.IsResolved = true;
            }

            reference.RuntimeVerificationRequired = true;

            return;
        }

        // 지원하지 않는 참조 유형은 원본 유지
        if (reference.Kind != MsiFormattedReferenceKind.Property)
        {
            reference.Status = "UNSUPPORTED";
            reference.Reason = "지원하지 않는 참조 유형입니다.";
            return;
        }

        // 지연 실행 CustomAction의 전달 데이터
        if (reference.ReferenceKey == "CustomActionData")
        {
            reference.Kind =
                MsiFormattedReferenceKind.CustomActionData;

            reference.Status = "RUNTIME REQUIRED";

            reference.Reason =
                "실제 CustomAction 실행 시 전달되는 값이 필요합니다.";

            return;
        }

        // 동일 이름의 Directory 참조 존재 여부 확인
        bool hasDirectoryReference =
            directories != null &&
            directories.Exists(directory =>
                string.Equals(
                    directory.Directory,
                    reference.ReferenceKey,
                    StringComparison.Ordinal));

        // Hidden Property는 Directory 참조보다 우선 보호
        if (properties.TryGetValue(
                reference.ReferenceKey,
                out var sensitiveProperty) &&
            sensitiveProperty.IsListedInMsiHiddenProperties)
        {
            reference.IsSensitive = true;
            reference.Status = "REDACTED";
            reference.Reason =
                "Hidden Property 값은 치환하지 않습니다.";

            return;
        }

        // Property와 Directory가 동일 이름을 사용하면
        // 실제 설치 시점의 값을 임의로 확정하지 않음
        if (hasDirectoryReference &&
            properties.ContainsKey(reference.ReferenceKey))
        {
            reference.Status = "AMBIGUOUS REFERENCE";

            reference.Reason =
                "동일 이름의 Property 및 Directory 참조가 존재합니다.";

            return;
        }

        // Directory 기반 Formatted 문자열 해석
        if (hasDirectoryReference)
        {
            reference.Kind =
                MsiFormattedReferenceKind.Directory;

            var directoryResult =
                MsiDirectoryReferenceResolver.Resolve(
                    reference.ReferenceKey,
                    directories);

            reference.Status = directoryResult.Status;
            reference.Reason = directoryResult.Reason;

            if (directoryResult.Status == "ESTIMATED")
            {
                reference.ResolvedValue =
                    directoryResult.EstimatedPathWithSeparator;

                reference.IsResolved = true;
            }

            reference.RuntimeVerificationRequired = true;

            return;
        }

        // 중복 Property 참조는 임의로 선택하지 않음
        if (duplicateNames.Contains(reference.ReferenceKey))
        {
            reference.Status = "AMBIGUOUS REFERENCE";

            reference.Reason =
                "중복된 Property 식별자가 존재합니다.";

            return;
        }

        // 정적 Property 정보가 없는 경우 원본 참조 유지
        if (!properties.TryGetValue(
            reference.ReferenceKey,
            out var property))
        {
            reference.Status = "REFERENCE REQUIRED";

            reference.Reason =
                "정적 Property 값을 찾지 못했습니다. " +
                "Directory 또는 런타임 Property 확인이 필요합니다.";

            return;
        }

        // Hidden Property 값은 치환 결과에 노출하지 않음
        if (property.IsListedInMsiHiddenProperties)
        {
            reference.IsSensitive = true;
            reference.Status = "REDACTED";

            reference.Reason =
                "Hidden Property 값의 노출을 방지하기 위해 치환하지 않습니다.";

            return;
        }

        if (!property.IsIdentifierValid ||
            property.AnalysisStatus != "ANALYZED")
        {
            reference.Status = "INVALID REFERENCE";

            reference.Reason =
                "유효한 Property 분석 결과가 필요합니다.";

            return;
        }

        if (!property.HasStaticValue)
        {
            reference.Status = "RUNTIME REQUIRED";

            reference.Reason =
                "사용할 수 있는 정적 Property 값이 없습니다.";

            return;
        }

        // Property 값은 재귀적으로 치환하지 않음
        reference.ResolvedValue = property.Value;

        reference.IsResolved = true;

        reference.Status = "ESTIMATED";

        reference.Reason =
            "MSI Property 테이블의 정적 값을 사용했습니다.";

        reference.RuntimeVerificationRequired = true;
    }
}
