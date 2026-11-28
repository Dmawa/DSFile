//
//  DSSignatureInfo.h — 只读诊断：本 App 的签名标识 / TeamIdentifier / 安装方式
//
//  用途：
//    · TrollStore 判定（TeamIdentifier == TROLLTROLL）—— 免越狱环境下唯一
//      "不需要任何权限就能拿到"的可靠信号，用来解释"为什么只读可达"；
//    · 越狱环境下判断「权限没给」还是「沙盒在拦」（看 entitlements）。
//
//  设计原则（与全项目一致）：
//    · 只读、只诊断，**绝不影响激活流程**，拿不到就如实说"拿不到"；
//    · 只用签名确定的 API：csops(2) 与 Security.framework 里签名稳定的两个函数
//      （SecTaskCreateFromSelf / SecTaskCopyValueForEntitlement）；
//      其它私有接口一律不碰，避免"猜签名导致崩溃"。
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// 最佳努力地取签名标识（CodeDirectory identifier）；取不到返回 nil
FOUNDATION_EXPORT NSString * _Nullable DSSignatureIdentifier(void);

/// 签名里的 TeamIdentifier（取不到返回 nil）
FOUNDATION_EXPORT NSString * _Nullable DSSignatureTeamIdentifier(void);

/// 签名里的 application-identifier（形如 TEAMID.bundle.id；取不到返回 nil）
FOUNDATION_EXPORT NSString * _Nullable DSSignatureApplicationIdentifier(void);

/// 是不是 TrollStore 安装的：
///   · TeamIdentifier == "TROLLTROLL"，或
///   · application-identifier 以 "TROLLTROLL." 开头
/// 这是**不需要任何权限**就能拿到的可靠信号（真机日志里 TrollStore 安装的包就是 TROLLTROLL）。
FOUNDATION_EXPORT BOOL DSSignatureIsTrollStoreInstalled(void);

/// TrollStore 判定的依据（一句话，给日志/界面用；不是 TrollStore 时返回 nil）
FOUNDATION_EXPORT NSString * _Nullable DSSignatureTrollStoreEvidence(void);

/// 读一条本 App 自己的 entitlement（值统一转成字符串；没有该键返回 nil）。
/// 用途：判断越狱环境里「权限没给」还是「沙盒在拦」——例如
/// platform-application / com.apple.private.security.container-required。
FOUNDATION_EXPORT NSString * _Nullable DSSignatureEntitlementValue(NSString *key);

/// 越狱相关 entitlements 的逐条诊断（多行，给日志 / 设置页）
FOUNDATION_EXPORT NSString *DSSignatureEntitlementDiagnosticReport(void);

/// 多行诊断报告（用于写日志）：签名标识 / TeamIdentifier / application-identifier / 安装方式
FOUNDATION_EXPORT NSString *DSSignatureDiagnosticReport(void);

/// 单行摘要（用于激活结论里附带一句）
FOUNDATION_EXPORT NSString *DSSignatureSummaryLine(void);

NS_ASSUME_NONNULL_END
