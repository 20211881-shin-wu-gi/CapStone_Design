namespace MSIRiskAnalyzer;

// MSI Component 속성 및 기준 리소스 분석
public static class MsiComponentAttributeAnalyzer
{
    // 현재 지원하는 Component 속성 비트
    private const int KnownAttributeMask = 0x0FFF;

    // Component 속성 및 KeyPath 유형 분석
    public static void Analyze(MsiComponentInfo component)
    {
        // Attributes 값이 없는 경우
        if (!component.Attributes.HasValue)
        {
            component.AttributesStatus = "INVALID";

            component.AttributesAnalysisReason =
                "Attributes 값이 존재하지 않습니다.";

            component.KeyPathType = "UNKNOWN";

            component.KeyPathAnalysisReason =
                "Attributes 정보가 없어 기준 리소스를 분류할 수 없습니다.";

            return;
        }

        int attributes = component.Attributes.Value;

        // 음수 속성값은 정상적인 비트 조합으로 처리하지 않음
        if (attributes < 0)
        {
            component.AttributesStatus = "INVALID";

            component.AttributesAnalysisReason =
                "Attributes 값이 음수입니다.";

            component.KeyPathType = "UNKNOWN";

            component.KeyPathAnalysisReason =
                "유효하지 않은 Attributes 값입니다.";

            return;
        }

        // 설치 위치 관련 속성 분석
        int locationFlags = attributes & 0x0003;

        component.IsLocalOnly = locationFlags == 0;
        component.IsSourceOnly = locationFlags == 1;
        component.IsOptional = locationFlags == 2;

        // 개별 비트 플래그 분석
        component.IsRegistryKeyPath =
            (attributes & 0x0004) != 0;

        component.IsSharedDllRefCount =
            (attributes & 0x0008) != 0;

        component.IsPermanent =
            (attributes & 0x0010) != 0;

        component.IsOdbcDataSource =
            (attributes & 0x0020) != 0;

        component.IsTransitive =
            (attributes & 0x0040) != 0;

        component.IsNeverOverwrite =
            (attributes & 0x0080) != 0;

        component.Is64Bit =
            (attributes & 0x0100) != 0;

        component.IsDisableRegistryReflection =
            (attributes & 0x0200) != 0;

        component.IsUninstallOnSupersedence =
            (attributes & 0x0400) != 0;

        component.IsShared =
            (attributes & 0x0800) != 0;

        // 현재 지원하지 않는 비트 확인
        component.UnknownAttributeBits =
            attributes & ~KnownAttributeMask;

        // 서로 충돌하는 속성 조합 확인
        if (locationFlags == 3)
        {
            component.AttributesStatus = "INVALID";

            component.AttributesAnalysisReason =
                "SourceOnly와 Optional 속성이 동시에 설정되어 있습니다.";
        }
        else if (component.IsRegistryKeyPath &&
                 component.IsOdbcDataSource)
        {
            component.AttributesStatus = "INVALID";

            component.AttributesAnalysisReason =
                "RegistryKeyPath와 ODBCDataSource 속성이 충돌합니다.";
        }
        else if (component.UnknownAttributeBits != 0)
        {
            component.AttributesStatus = "PARTIAL";

            component.AttributesAnalysisReason =
                $"지원하지 않는 속성 비트가 존재합니다: " +
                $"0x{component.UnknownAttributeBits:X}";
        }
        else
        {
            component.AttributesStatus = "ANALYZED";

            component.AttributesAnalysisReason =
                "지원하는 Component 속성 비트 해석을 완료했습니다.";
        }

        // 기준 리소스 유형 분석
        AnalyzeKeyPath(component);
    }

    // Component 기준 리소스 유형 분류
    private static void AnalyzeKeyPath(
        MsiComponentInfo component)
    {
        // 서로 충돌하는 기준 리소스 속성 확인
        if (component.IsRegistryKeyPath &&
            component.IsOdbcDataSource)
        {
            component.KeyPathType = "INVALID";

            component.KeyPathAnalysisReason =
                "레지스트리와 ODBC 기준 리소스 속성이 동시에 설정되어 있습니다.";

            return;
        }

        // 기준 리소스 참조 키가 없는 경우
        if (string.IsNullOrEmpty(component.KeyPath))
        {
            if (component.IsRegistryKeyPath ||
                component.IsOdbcDataSource)
            {
                component.KeyPathType = "INVALID";

                component.KeyPathAnalysisReason =
                    "기준 리소스 유형이 지정되었으나 참조 키가 없습니다.";
            }
            else
            {
                component.KeyPathType = "DIRECTORY";

                component.KeyPathAnalysisReason =
                    "Component의 설치 대상 디렉터리를 기준 리소스로 사용합니다.";
            }

            return;
        }

        // 레지스트리 기준 리소스
        if (component.IsRegistryKeyPath)
        {
            component.KeyPathType = "REGISTRY";

            component.KeyPathAnalysisReason =
                "Registry 테이블의 레코드를 참조하는 유형입니다.";

            return;
        }

        // ODBC 기준 리소스
        if (component.IsOdbcDataSource)
        {
            component.KeyPathType = "ODBC DATA SOURCE";

            component.KeyPathAnalysisReason =
                "ODBCDataSource 테이블의 레코드를 참조하는 유형입니다.";

            return;
        }

        // 일반 파일 기준 리소스
        component.KeyPathType = "FILE";

        component.KeyPathAnalysisReason =
            "File 테이블의 레코드를 참조하는 유형입니다.";
    }
}
