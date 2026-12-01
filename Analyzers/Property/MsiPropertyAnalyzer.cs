using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// MSI Property 테이블 조회 및 정적 분석기
public static class MsiPropertyAnalyzer
{
    // MSI 식별자 기본 형식
    private static readonly Regex IdentifierPattern = new(
        @"\A[A-Za-z_][A-Za-z0-9_.]*\z",
        RegexOptions.CultureInvariant);

    public static List<MsiPropertyInfo> Read(
        IntPtr database)
    {
        // Property 테이블이 없는 경우 빈 목록 반환
        if (!MsiDatabaseReader.TableExists(
            database,
            "Property"))
        {
            return new List<MsiPropertyInfo>();
        }

        // 공통 MSI 데이터베이스 조회 모듈 재사용
        var properties =
            MsiDatabaseReader.ExecuteQuery(
                database,
                "SELECT `Property`, `Value` FROM `Property`",
                record => new MsiPropertyInfo
                {
                    Property =
                        MsiDatabaseReader.ReadString(record, 1),

                    Value =
                        MsiDatabaseReader.ReadString(record, 2)
                });

        Analyze(properties);

        return properties;
    }

    // Property 목록의 유형 및 선언 정보 분석
    public static void Analyze(
        List<MsiPropertyInfo> properties)
    {
        ArgumentNullException.ThrowIfNull(properties);

        // 보안 관련 Property 선언 목록 수집
        var secureProperties = ReadDeclaredPropertyNames(
            properties,
            "SecureCustomProperties");

        var hiddenProperties = ReadDeclaredPropertyNames(
            properties,
            "MsiHiddenProperties");

        // 중복 식별자 확인
        var knownNames = new HashSet<string>(
            StringComparer.Ordinal);

        var duplicateNames = new HashSet<string>(
            StringComparer.Ordinal);

        foreach (var property in properties)
        {
            if (!knownNames.Add(property.Property))
            {
                duplicateNames.Add(property.Property);
            }
        }

        // 개별 Property 분석
        foreach (var property in properties)
        {
            AnalyzeProperty(
                property,
                secureProperties,
                hiddenProperties,
                duplicateNames);
        }
    }

    // 개별 Property의 식별자 및 유형 분석
    private static void AnalyzeProperty(
        MsiPropertyInfo property,
        HashSet<string> secureProperties,
        HashSet<string> hiddenProperties,
        HashSet<string> duplicateNames)
    {
        // 이전 분석 상태 초기화
        property.Kind = MsiPropertyKind.Unknown;
        property.IsIdentifierValid = false;

        property.HasStaticValue =
            !string.IsNullOrEmpty(property.Value);

        property.IsListedInSecureCustomProperties = false;
        property.IsListedInMsiHiddenProperties = false;

        property.RuntimeValueVerified = false;
        property.RuntimeValueVerificationRequired = true;

        property.AnalysisStatus = "NOT ANALYZED";
        property.AnalysisReason = "";

        // 식별자 형식 검증
        if (string.IsNullOrWhiteSpace(property.Property) ||
            !IdentifierPattern.IsMatch(property.Property))
        {
            property.AnalysisStatus = "INVALID";

            property.AnalysisReason =
                "유효하지 않은 Property 식별자입니다.";

            return;
        }

        property.IsIdentifierValid = true;

        // 중복 식별자는 정상 참조 대상으로 확정하지 않음
        if (duplicateNames.Contains(property.Property))
        {
            property.AnalysisStatus = "INVALID";

            property.AnalysisReason =
                "중복된 Property 식별자가 존재합니다.";

            return;
        }

        // Public 및 Private Property 분류
        bool containsLowercase = false;

        foreach (char character in property.Property)
        {
            if (character >= 'a' && character <= 'z')
            {
                containsLowercase = true;
                break;
            }
        }

        property.Kind = containsLowercase
            ? MsiPropertyKind.Private
            : MsiPropertyKind.Public;

        // 보안 관련 선언 목록에 포함되는지 확인
        property.IsListedInSecureCustomProperties =
            secureProperties.Contains(property.Property);

        property.IsListedInMsiHiddenProperties =
            hiddenProperties.Contains(property.Property);

        // 정적 분석 완료
        property.AnalysisStatus = "ANALYZED";

        property.AnalysisReason =
            "Property 식별자 및 정적 값 분석을 완료했습니다. " +
            "실제 설치 시점의 값은 확인하지 않았습니다.";
    }

    // 세미콜론으로 구분된 Property 선언 목록 해석
    private static HashSet<string> ReadDeclaredPropertyNames(
        List<MsiPropertyInfo> properties,
        string declarationName)
    {
        var result = new HashSet<string>(
            StringComparer.Ordinal);

        MsiPropertyInfo? declaration = null;

        foreach (var property in properties)
        {
            if (!string.Equals(
                property.Property,
                declarationName,
                StringComparison.Ordinal))
            {
                continue;
            }

            // 선언 Property가 중복되면 신뢰하지 않음
            if (declaration != null)
            {
                return result;
            }

            declaration = property;
        }

        if (declaration == null ||
            string.IsNullOrEmpty(declaration.Value))
        {
            return result;
        }

        foreach (string name in declaration.Value.Split(';'))
        {
            // 유효한 식별자만 선언 목록에 포함
            if (IdentifierPattern.IsMatch(name))
            {
                result.Add(name);
            }
        }

        return result;
    }
}
