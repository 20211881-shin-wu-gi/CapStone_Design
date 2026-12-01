using System.Security.AccessControl;

namespace MSIRiskAnalyzer;

// Windows Generic 권한을 개별 파일 시스템 권한으로 변환
public static class AclRightsMapper
{
    public const uint GenericRead = 0x80000000;
    public const uint GenericWrite = 0x40000000;
    public const uint GenericExecute = 0x20000000;
    public const uint GenericAll = 0x10000000;

    public const uint GenericMask =
        GenericRead |
        GenericWrite |
        GenericExecute |
        GenericAll;

    // Generic 권한 포함 여부 확인
    public static bool ContainsGenericRights(uint rights)
    {
        return (rights & GenericMask) != 0;
    }

    // 원본 비트 마스크를 개별 권한으로 변환
    public static uint Map(uint originalRights)
    {
        uint mappedRights = originalRights & ~GenericMask;

        if ((originalRights & GenericRead) != 0)
            mappedRights |= 0x00120089;

        if ((originalRights & GenericWrite) != 0)
            mappedRights |= 0x00120116;

        if ((originalRights & GenericExecute) != 0)
            mappedRights |= 0x001200A0;

        if ((originalRights & GenericAll) != 0)
            mappedRights |= 0x001F01FF;

        return mappedRights;
    }

    // FileSystemRights 형식의 권한 변환
    public static FileSystemRights Map(FileSystemRights rights)
    {
        uint originalRights = unchecked((uint)(int)rights);

        return (FileSystemRights)unchecked(
            (int)Map(originalRights));
    }

    // 요청한 권한 비트가 모두 포함되어 있는지 확인
    public static bool ContainsAll(
        uint rights,
        FileSystemRights requiredRights)
    {
        uint required = unchecked((uint)(int)requiredRights);

        return required != 0 &&
               (rights & required) == required;
    }
}
