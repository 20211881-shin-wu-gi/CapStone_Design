
# CapStone_Design

## MSI Security Analyzer

**Windows MSI Installation and Repair Privilege Escalation Risk Analyzer**

Windows MSI 설치·복구 과정의 권한상승 위험 검증 시스템

![Platform](https://img.shields.io/badge/Platform-Windows-blue)
![Language](https://img.shields.io/badge/Language-C%23-512BD4)
![Framework](https://img.shields.io/badge/.NET-10.0-512BD4)
![UI](https://img.shields.io/badge/UI-WinForms-blue)
![Status](https://img.shields.io/badge/Status-In%20Development-orange)

---

## 1. 프로젝트 개요

MSI Security Analyzer는 Windows Installer(MSI)의 설치 및 복구 과정에서 발생할 수 있는 잠재적 권한상승 위험을 분석하고, 관련 실행 증거를 검증하기 위한 Windows 기반 보안 분석 시스템이다.

MSI 내부의 CustomAction 정보와 Windows 파일 시스템의 접근 제어 목록(ACL)을 분석하여 고권한 실행 경로 및 일반 사용자의 접근 가능성을 확인한다.

또한 격리된 가상 환경에서 수집한 Canary 실행 증거, MSI 설치 로그 및 Sysmon 프로세스 이벤트를 연계하여 실제 고권한 실행 경로를 검증한다.

분석 결과는 GUI를 통해 제공하며, HTML 및 TXT 형식의 보안 분석 보고서로 저장할 수 있다.

## 2. 개발 배경 및 목적

Windows Installer는 소프트웨어 설치, 복구 및 제거 과정에서 높은 권한으로 특정 작업을 수행할 수 있다.

이러한 과정에서 고권한으로 실행되는 파일이나 관련 디렉터리에 부적절한 접근 권한이 설정되어 있다면 잠재적인 보안 위험이 발생할 수 있다.

본 프로젝트는 다음을 목적으로 한다.

- MSI 내부 CustomAction 정보 분석
- 고권한 실행 가능성이 있는 작업 식별
- 대상 파일 및 디렉터리의 ACL 분석
- 현재 실행 사용자 기준 실제 파일 접근 권한 검사
- Canary 및 시스템 로그 기반 고권한 실행 증거 검증
- 분석 결과와 판단 근거를 포함한 보안 보고서 생성
- 소프트웨어 배포 전 잠재적 보안 위험 검토 지원

## 3. 주요 기능

### 3.1 MSI 정적 분석

- MSI 제품명, 버전 및 제조사 정보 추출
- CustomAction 테이블 분석
- CustomAction 이름, 유형, Source, Target 및 실행 조건 확인
- 고권한 실행 후보 식별
- 지원되는 실행 명령에서 대상 스크립트 경로 추출

### 3.2 ACL 기반 위험 분석

- 대상 파일의 접근 제어 목록 분석
- 직접 부모 디렉터리 및 상위 디렉터리 권한 분석
- 일반 사용자 관련 보안 식별자(SID) 확인
- Allow 및 Deny 권한 규칙 분석
- Generic Access Rights 매핑
- Inherit Only 권한 규칙 필터링
- 파일 수정, 삭제 및 권한 변경 관련 권한 구분
- 파일 위험과 디렉터리 위험의 분리 분석

### 3.3 실제 사용자 접근 권한 검사

- 현재 실행 사용자 및 SID 확인
- 관리자 및 SYSTEM 실행 컨텍스트 확인
- 현재 사용자 기준 파일 읽기 접근 검사
- 현재 사용자 기준 파일 쓰기 접근 검사
- 파일 내용을 변경하지 않는 접근 요청 방식 적용
- 관리자 및 SYSTEM 컨텍스트에서 검사 보류
- 독립적인 파일 접근 권한 검사 기능 제공
- 접근 검사 결과의 구조화 및 상태 관리

### 3.4 종합 보안 분석

- ACL 기반 최초 위험 판정 보존
- 실제 사용자 접근 검사 결과 연계
- ACL 분석 결과와 실제 접근 결과 비교
- 사용자별 접근 검사 결과 구분
- 위험 판정 근거 및 권장 조치 제공
- 분석 범위 및 한계 명시

현재 종합 분석은 두 분석 결과를 연계하여 판단 근거를 제공하며, 실제 접근 검사 결과만으로 기존 위험 등급을 자동 변경하지 않는다.

### 3.5 MSI 로그 분석

- Windows Installer 상세 로그 분석
- MSI 파일 및 ProductCode 기반 로그 연관성 확인
- 설치 및 복구 성공 여부 확인
- 오류 및 권한 상승 요구 관련 메시지 분석
- 분석 대상 MSI와 일치하지 않는 로그 구분

### 3.6 Sysmon 이벤트 분석

- Sysmon Event ID 1 기반 프로세스 생성 이벤트 분석
- 프로세스 실행 계정 및 무결성 수준 확인
- 프로세스 실행 명령줄 분석
- ProcessGuid 및 ParentProcessGuid 확인
- 특정 실행 시각 주변의 과거 이벤트 조회

### 3.7 Canary 실행 증거 검증

- 격리된 가상 환경에서 수집한 무해한 Canary 실행 증거 분석
- 실행 계정 및 실행 시각 확인
- 대상 스크립트 경로 확인
- SYSTEM 권한 실행 이력 검증
- 현재 위험 판정과 과거 실행 증거 구분

### 3.8 실행 증거 연계

- Canary 실행 증거와 MSI 설치 로그 연계
- Sysmon 프로세스 생성 이벤트 연계
- 실행 계정 및 스크립트 경로 비교
- ProcessGuid 및 ParentProcessGuid 기반 부모 프로세스 관계 확인
- Windows Installer 서비스 프로세스와 스크립트 실행 프로세스의 관계 검증

### 3.9 보안 분석 보고서 출력

- HTML 형식의 보안 분석 보고서 생성
- TXT 형식의 상세 분석 보고서 생성
- 분석 일시 및 MSI 기본 정보 기록
- 위험 판정 및 판단 근거 기록
- ACL 및 실제 접근 검사 결과 포함
- Canary, MSI 로그 및 Sysmon 연계 증거 포함
- 분석 범위 및 한계 명시
- HTML 인코딩을 통한 분석 문자열의 안전한 출력

## 4. 시스템 아키텍처

```mermaid
flowchart TD
    A[MSI 파일 선택] --> B[MSI 정적 분석]
    B --> C[CustomAction 분석]
    C --> D[고권한 실행 후보 및 대상 경로 식별]

    D --> E[파일 및 디렉터리 ACL 분석]
    D --> F[현재 사용자 접근 권한 검사]

    E --> G[종합 보안 분석]
    F --> G

    H[Canary 실행 증거] --> K[실행 증거 연계]
    I[MSI 설치 로그] --> K
    J[Sysmon 프로세스 이벤트] --> K

    G --> L[최종 분석 결과]
    K --> L

    L --> M[Windows Forms GUI]
    L --> N[HTML 보고서]
    L --> O[TXT 보고서]
```

## 5. 위험 판정 및 검증 기준

### 5.1 위험 판정

| 상태 | 설명 |
|---|---|
| POTENTIAL | 고권한 실행 후보와 대상 파일의 수정 관련 ACL 권한이 식별된 상태 |
| REVIEW REQUIRED | 추가적인 권한 및 실행 경로 검토가 필요한 상태 |
| UNKNOWN | 분석에 필요한 정보가 부족하거나 명확한 판단이 어려운 상태 |

POTENTIAL은 잠재적인 보안 위험을 의미하며, 실제 권한상승 취약점이 확정되었다는 의미는 아니다.

### 5.2 ACL 분석 상태

| 상태 | 설명 |
|---|---|
| DETECTED | 대상 파일에서 일반 사용자 관련 수정 권한 지표가 탐지된 상태 |
| NOT CONFIRMED | 분석 범위 내에서 해당 권한이 확인되지 않은 상태 |
| UNKNOWN | 권한 관계가 불명확하거나 추가 검토가 필요한 상태 |

### 5.3 실제 파일 접근 검사 상태

| 상태 | 설명 |
|---|---|
| ALLOWED | 현재 사용자 기준 해당 파일 접근 요청 허용 |
| DENIED | 현재 사용자 기준 해당 파일 접근 요청 거부 |
| NOT TESTED | 해당 접근 검사를 수행하지 않은 상태 |
| UNKNOWN | 접근 요청 결과를 명확하게 판단할 수 없는 상태 |

### 5.4 실행 증거 검증 상태

| 상태 | 설명 |
|---|---|
| HISTORICAL EXECUTION VERIFIED | 과거 고권한 실행 증거 확인 |
| PROCESS CHAIN VERIFIED | 프로세스 GUID 기반 실행 관계 확인 |
| TEMPORAL CORRELATION | 시간 및 관련 실행 정보의 연관성 확인 |
| PARTIALLY CORRELATED | 일부 실행 증거만 연계된 상태 |
| NOT VERIFIED | 실행 증거가 충분히 확인되지 않은 상태 |
| BLOCKED | 관련 MSI 로그에서 권한 요구 등으로 작업이 차단된 상태 |

위 상태들은 서로 다른 분석 단계의 결과이며, 하나의 위험 등급으로 통합되는 것은 아니다.

과거 관리자 승인 설치에서의 SYSTEM 실행 확인은 비인가 권한상승 성공을 의미하지 않는다.

## 6. 기술 스택

| 구분 | 기술 |
|---|---|
| Programming Language | C# |
| Framework | .NET 10 |
| User Interface | Windows Forms |
| Operating System | Windows 11 |
| MSI Package Creation | WiX Toolset |
| Process Monitoring | Microsoft Sysmon |
| Permission Analysis | Windows ACL, SID |
| Development Environment | Visual Studio Code |
| Virtualization | Oracle VirtualBox |
| Version Control | Git, GitHub |
| Report Format | HTML, TXT |

## 7. 프로젝트 구조

```text
CapStone_Design/
│
├── Analyzers/
│   ├── RiskAnalyzer.cs
│   ├── StructuredRiskAnalyzer.cs
│   ├── EffectiveAccessAnalyzer.cs
│   ├── MsiIdentityReader.cs
│   ├── MsiLogAnalyzer.cs
│   ├── SysmonAnalyzer.cs
│   ├── EvidenceCorrelationAnalyzer.cs
│   └── ReportExporter.cs
│
├── Forms/
│   ├── AnalyzerForm.cs
│   ├── MsiLogForm.cs
│   └── SysmonForm.cs
│
├── Models/
│   ├── AnalysisResult.cs
│   └── EffectiveAccessResult.cs
│
├── Verification/
│   └── CanaryVerifier.cs
│
├── Program.cs
├── MSIRiskAnalyzer.csproj
├── README.md
└── .gitignore
```

### 주요 파일 역할

| 파일 | 역할 |
|---|---|
| RiskAnalyzer.cs | ACL 분석 및 위험 판정, 실제 접근 검사 결과 연계 |
| StructuredRiskAnalyzer.cs | 구조화된 위험 분석 결과 반환 지원 |
| EffectiveAccessAnalyzer.cs | 현재 사용자 기준 실제 파일 접근 검사 |
| MsiIdentityReader.cs | MSI 식별 정보 추출 |
| MsiLogAnalyzer.cs | MSI 설치 및 복구 로그 분석 |
| SysmonAnalyzer.cs | Sysmon 프로세스 이벤트 분석 |
| EvidenceCorrelationAnalyzer.cs | Canary, MSI 로그 및 Sysmon 실행 증거 연계 |
| ReportExporter.cs | HTML 및 TXT 보고서 생성 |
| AnalyzerForm.cs | 메인 UI 및 전체 분석 기능 연동 |
| MsiLogForm.cs | MSI 로그 분석 UI |
| SysmonForm.cs | Sysmon 이벤트 조회 UI |
| AnalysisResult.cs | 종합 분석 결과 데이터 모델 |
| EffectiveAccessResult.cs | 실제 파일 접근 검사 결과 데이터 모델 |
| CanaryVerifier.cs | Canary 실행 증거 확인 |
| Program.cs | 프로그램 실행 진입점 |

## 8. 개발 및 실행 환경

### 필수 환경

- Windows 11
- .NET 10 SDK 또는 실행에 필요한 .NET Desktop Runtime
- Git (소스 코드 관리 시)

### 추가 실험 환경

- Oracle VirtualBox
- Windows 11 가상 머신
- WiX Toolset
- Microsoft Sysmon
- 관리자 및 표준 사용자 테스트 계정
- 실험용 MSI 및 관련 실행 증거

Sysmon과 WiX Toolset은 실행 증거 수집 및 실험용 MSI 제작에 사용된다.

기본적인 MSI 정적 분석과 보고서 출력에는 모든 실험 도구가 반드시 필요한 것은 아니다.

## 9. 빌드 및 실행 방법

프로젝트 저장소를 내려받은 후 프로젝트 루트 디렉터리에서 다음 명령어를 실행한다.

### 의존성 복원

```powershell
dotnet restore
```

### 프로젝트 빌드

```powershell
dotnet build
```

### 프로그램 실행

```powershell
dotnet run
```

### Release 버전 배포

```powershell
dotnet publish -c Release -r win-x64 --self-contained false -o ./publish
```

배포 폴더의 `MSIRiskAnalyzer.exe`를 실행한다.

프레임워크 종속 배포 방식이므로 실행 환경에 호환되는 .NET Desktop Runtime이 필요하다.

Sysmon 이벤트 조회에는 관리자 권한이 필요할 수 있으며, 표준 사용자 기준 실제 파일 접근 검사는 해당 표준 사용자 계정에서 일반 권한으로 실행해야 한다.

## 10. 프로그램 사용 방법

### MSI 보안 분석

1. MSI Security Analyzer를 실행한다.
2. MSI 파일 선택 버튼을 클릭한다.
3. 분석 대상 MSI 파일을 선택한다.
4. 제품 정보 및 CustomAction 분석 결과를 확인한다.
5. ACL 기반 위험 판정 및 실제 접근 검사 결과를 확인한다.
6. 관련 실행 증거가 존재하는 경우 검증 결과를 확인한다.
7. 보고서 저장 버튼을 이용하여 분석 결과를 저장한다.

### 독립 파일 접근 권한 검사

1. 표준 사용자 계정에서 프로그램을 실행한다.
2. 파일 접근 권한 검사 버튼을 클릭한다.
3. 검사 대상 파일을 선택한다.
4. 현재 사용자 정보와 읽기 및 쓰기 접근 요청 결과를 확인한다.

### MSI 로그 분석

1. MSI 로그 분석 버튼을 클릭한다.
2. 분석 대상 MSI와 관련된 설치 또는 복구 로그를 선택한다.
3. 로그 연관성 및 작업 성공 여부를 확인한다.

### Sysmon 이벤트 조회

1. 필요한 권한을 가진 계정에서 프로그램을 실행한다.
2. Sysmon 이벤트 조회 버튼을 클릭한다.
3. 프로세스 생성 이벤트 및 관련 실행 정보를 확인한다.

### 분석 보고서 저장

1. MSI 분석을 완료한다.
2. 보고서 저장 버튼을 클릭한다.
3. HTML 또는 TXT 형식을 선택한다.
4. 저장 위치를 지정한다.
5. 생성된 보고서를 확인한다.

## 11. 실험 및 검증 환경

| 항목 | 구성 |
|---|---|
| Host OS | Windows 11 |
| Guest OS | Windows 11 |
| Virtualization | Oracle VirtualBox |
| Administrator | MSILab |
| Standard User | TestUser |
| Test Package | MSILinkedCanaryLab.msi |
| Monitoring | Microsoft Sysmon |

실험은 호스트 시스템에 대한 영향을 최소화하기 위해 격리된 가상 환경에서 수행한다.

## 12. 주요 실험 결과

### 12.1 실제 파일 접근 검사

| 테스트 대상 | 읽기 접근 | 쓰기 접근 |
|---|---|---|
| 표준 사용자 소유 테스트 파일 | ALLOWED | ALLOWED |
| 쓰기 접근이 제한된 Canary 파일 | ALLOWED | DENIED |
| 관리자 실행 컨텍스트 | NOT TESTED | NOT TESTED |

표준 사용자 계정에서 쓰기 접근 허용 및 거부 사례를 구분하는 것을 확인하였다.

또한 별도의 테스트 파일에 대한 접근 검사 전후 SHA-256 해시값이 동일함을 확인하여 파일 내용이 변경되지 않았음을 검증하였다.

### 12.2 ACL 및 종합 위험 분석

| 분석 항목 | 실험 결과 |
|---|---|
| Elevated Candidate | True |
| Target File ACL | NotWritable |
| Direct Parent ACL | NotWritable |
| Ancestor Directory ACL | Writable |
| Directory Review | True |
| Standard User Write Access | DENIED |
| Risk Status | REVIEW REQUIRED |

대상 파일에 대한 쓰기 접근은 거부되었지만, 일부 상위 디렉터리에서 수정 관련 ACL 권한이 탐지되었으므로 추가 검토가 필요한 상태로 분류하였다.

### 12.3 고권한 실행 증거 연계

| 검증 항목 | 실험 결과 |
|---|---|
| Canary Execution User | NT AUTHORITY\SYSTEM |
| MSI Log Result | SUCCESS |
| Script Path Correlation | MATCHED |
| Parent Process GUID Correlation | MATCHED |
| Evidence Correlation | PROCESS CHAIN VERIFIED |

과거 관리자 승인 설치 과정에서 수집된 Canary 실행 증거, MSI 설치 로그 및 Sysmon 프로세스 이벤트의 연관성을 확인하였다.

이는 고권한 실행 경로에 대한 검증 결과이며, 비인가 권한상승 취약점의 악용 성공을 의미하지 않는다.

### 12.4 보고서 출력 검증

- 관리자 계정의 HTML 및 TXT 보고서 생성 확인
- 표준 사용자 계정의 HTML 보고서 생성 확인
- 주요 분석 결과 및 실행 증거 포함 확인
- 한글 및 영문 출력 확인
- 보고서 저장 취소 및 덮어쓰기 확인 동작 검증

## 13. 분석 범위 및 한계

- 현재 정적 분석은 지원되는 CustomAction 유형과 명령줄 패턴을 중심으로 수행한다.
- 모든 DLL, EXE 및 동적으로 결정되는 실행 경로를 분석하지는 않는다.
- ACL 분석은 잠재적 권한 위험을 식별하기 위한 분석이며, 모든 사용자의 유효 권한을 완전히 계산하는 것은 아니다.
- 실제 파일 접근 검사는 현재 실행 사용자 기준으로 수행한다.
- 쓰기 접근 거부만으로 모든 파일 변경 가능성을 배제할 수 없다.
- 파일 삭제 및 교체 가능성은 실제 동작으로 검증하지 않았다.
- Sysmon 이벤트 및 MSI 로그가 존재하지 않는 경우 실행 증거 연계가 제한될 수 있다.
- Canary 실행 이력은 현재 시점의 권한상승 취약점 존재를 보장하지 않는다.
- 위험 미탐지는 해당 MSI의 전체 보안 안전성을 보장하지 않는다.

## 14. 개발 진행 현황

- [x] MSI 기본 정보 분석
- [x] CustomAction 정적 분석
- [x] ACL 기반 위험 분석
- [x] Generic Access Rights 처리
- [x] Inherit Only 권한 규칙 처리
- [x] 파일 및 상위 디렉터리 위험 분리 분석
- [x] 실제 사용자 파일 접근 권한 검사
- [x] 실제 접근 검사 결과 구조화
- [x] ACL 및 실제 접근 검사 결과 연계
- [x] MSI 로그 분석
- [x] Sysmon 이벤트 분석
- [x] Canary 실행 증거 분석
- [x] 프로세스 GUID 기반 증거 연계
- [x] Windows Forms 기반 GUI
- [x] HTML 및 TXT 보고서 출력
- [ ] CustomAction 분석 지원 범위 확대
- [ ] 분석 정확도 및 예외 처리 개선
- [ ] 다양한 MSI 대상 실험 및 성능 평가
- [ ] 전체 기능 통합 테스트
- [ ] 최종 배포 및 시연 준비

## 15. 향후 개발 계획

- 다양한 CustomAction 유형에 대한 정적 분석 범위 확대
- ACL 분석 및 위험 판정 기준 개선
- 사용자별 접근 검사 정확도 개선
- 다양한 실제 배포용 MSI 분석 및 비교 평가
- 분석 결과의 가독성 및 사용자 인터페이스 개선
- 예외 상황에 대한 안정성 검증
- 전체 기능 통합 테스트 및 최종 배포

## 16. 프로젝트 활용 범위

본 프로젝트는 교육 및 보안 연구 목적으로 개발되는 시스템이다.

허가된 시스템 및 격리된 실험 환경에서 사용하며, 소프트웨어 설치 및 배포 과정의 잠재적 보안 위험을 검토하고 관련 실행 증거를 분석하는 것을 목적으로 한다.

---

**MSI Security Analyzer**

Windows MSI Installation and Repair Privilege Escalation Risk Analyzer

Capstone Design Project

