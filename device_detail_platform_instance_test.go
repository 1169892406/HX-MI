package main

import "testing"

/*
 * ★ 2026-11-25 装机实测回归：platform_instance 必须与平台 DB 的能力实例名逐字一致。
 *
 * 实测事实：台灯平台 DB（device_capabilities）里指示灯实例是 `indicator_light_on`
 * （下划线），而 alpha.207 的 device_detail 返回 `indicator-light_on`（连字符）——
 * MIoT URN 服务段自带连字符（`service:indicator-light:…`），actionNameOf 原样透传。
 * App/PC 按实例名查状态行 ⇒ 永远查不到 ⇒ 指示灯「未知」。
 */
func TestPlatformInstanceOfMatchesPairedInstanceNames(t *testing.T) {
	svc := miotService{IID: 3, Type: "urn:miot-spec-v2:service:indicator-light:0000008C:chuangmi-m3:1"}
	pr := miotProperty{IID: 1, Type: "urn:miot-spec-v2:property:on:00000006:chuangmi-m3:1"}

	if got := platformInstanceOf(svc, pr, true); got != "switch" {
		t.Fatalf("主实例必须返回能力名 switch，实际 %q", got)
	}
	if got := platformInstanceOf(svc, pr, false); got != "indicator_light_on" {
		t.Fatalf("平台 DB 实例名是 indicator_light_on（下划线），实际 %q —— 连字符会让状态行永远查不到", got)
	}
}
