#!/usr/bin/env python3
"""Telegram bot for Oracle Cloud (OCI) management.

Runs on srv-main as museops. Only the owner (first user to /start) can use it.
"""
import asyncio
import base64
import ipaddress
import json
import logging
import os
import secrets
import subprocess
import time
from datetime import datetime, timedelta, timezone

import oci
from telegram import BotCommand, InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (Application, CallbackQueryHandler, CommandHandler,
                          ContextTypes)

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE, "config.json")
OWNER_PATH = os.path.join(BASE, "owner.json")
LOG_PATH = os.path.join(BASE, "bot.log")

TRIAL_TOTAL_EUR = 250.0
TRIAL_START = datetime(2026, 10, 30, tzinfo=timezone.utc)
TRIAL_EXPIRY = "2026-11-28"
A1_CORE_CAP = 16
A1_MEM_CAP_GB = 96
NEW_MACHINE_IP = "130.61.117.250"

# Pending delete confirmations: short token -> instance OCID.
# Telegram callback_data is limited to 64 bytes, far too short for a full
# OCID (~100 chars), so the confirm button carries only this token.
PENDING_DELETES = {}

logging.basicConfig(
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    level=logging.INFO,
    handlers=[logging.FileHandler(LOG_PATH), logging.StreamHandler()],
)
log = logging.getLogger("oci-bot")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("telegram").setLevel(logging.WARNING)

with open(CONFIG_PATH) as f:
    CFG = json.load(f)


def _load_accounts():
    """Load accounts. New format: {"accounts": [{alias, user, tenancy,
    fingerprint, region, key_file}, ...]}. Old flat single-account format
    is wrapped as alias "frankfurt"."""
    raw = CFG.get("accounts")
    if isinstance(raw, list) and raw:
        out = []
        for a in raw:
            out.append({
                "alias": a["alias"],
                "user": a["user"],
                "tenancy": a["tenancy"],
                "fingerprint": a["fingerprint"],
                "region": a["region"],
                "key_file": a["key_file"],
            })
        return out
    return [{
        "alias": "frankfurt",
        "user": CFG["oci_user"],
        "tenancy": CFG["oci_tenancy"],
        "fingerprint": CFG["oci_fingerprint"],
        "region": CFG["oci_region"],
        "key_file": CFG["oci_key_file"],
    }]


ACCOUNTS = _load_accounts()
ACCOUNTS_BY_ALIAS = {a["alias"]: a for a in ACCOUNTS}


def get_account(alias):
    try:
        return ACCOUNTS_BY_ALIAS[alias]
    except KeyError:
        raise ValueError("未知账号：%s" % alias)


def _oci_cfg(acct):
    """Strip the alias; return a plain OCI SDK config dict."""
    return {
        "user": acct["user"],
        "tenancy": acct["tenancy"],
        "fingerprint": acct["fingerprint"],
        "region": acct["region"],
        "key_file": acct["key_file"],
    }


SSH_PUBKEY = CFG.get("ssh_pubkey", "")
KEYS_DIR = os.path.join(BASE, "keys")


def generate_ssh_keypair(name):
    """Generate a fresh RSA-2048 PEM key pair for a new instance.

    Returns (private_key_path, public_key_str). The caller must delete
    the private key file after it has been delivered to the user.
    """
    os.makedirs(KEYS_DIR, mode=0o700, exist_ok=True)
    priv_path = os.path.join(KEYS_DIR, name + ".pem")
    pub_path = priv_path + ".pub"
    for p in (priv_path, pub_path):
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
    subprocess.run(
        ["ssh-keygen", "-t", "rsa", "-b", "2048", "-m", "PEM",
         "-f", priv_path, "-N", "", "-C", name],
        check=True, capture_output=True, timeout=60)
    os.chmod(priv_path, 0o600)
    with open(pub_path) as f:
        pubkey = f.read().strip()
    os.remove(pub_path)
    return priv_path, pubkey


def load_owner():
    try:
        with open(OWNER_PATH) as f:
            return json.load(f).get("owner_id")
    except Exception:
        return None


def save_owner(uid):
    with open(OWNER_PATH, "w") as f:
        json.dump({"owner_id": uid}, f)
    os.chmod(OWNER_PATH, 0o600)


async def is_owner(update: Update) -> bool:
    uid = update.effective_user.id
    owner = load_owner()
    if owner is None:
        save_owner(uid)
        log.info("Owner locked to Telegram user %s", uid)
        return True
    if owner == uid:
        return True
    log.warning("Rejected non-owner Telegram user %s", uid)
    return False


async def deny(update: Update):
    try:
        if update.callback_query:
            await update.callback_query.answer("这个机器人只认它的主人。", show_alert=True)
        elif update.message:
            await update.message.reply_text("这个机器人只认它的主人，你用不了。")
    except Exception:
        pass


def short_err(e):
    s = str(e)
    return s if len(s) <= 300 else s[:300] + "..."


def _compute(acct):
    return oci.core.ComputeClient(_oci_cfg(acct))


def _vcn(acct):
    return oci.core.VirtualNetworkClient(_oci_cfg(acct))


def list_instances_sync(acct):
    cc = _compute(acct)
    vcn = _vcn(acct)
    insts = [i for i in cc.list_instances(acct["tenancy"]).data
             if i.lifecycle_state != "TERMINATED"]
    out = []
    for inst in insts:
        pub = "-"
        subnet_id = None
        try:
            atts = cc.list_vnic_attachments(acct["tenancy"], instance_id=inst.id).data
            for att in atts:
                v = vcn.get_vnic(att.vnic_id).data
                subnet_id = v.subnet_id
                if v.public_ip:
                    pub = v.public_ip
                    break
        except Exception as e:
            log.warning("VNIC lookup failed for %s: %s", inst.id, e)
        sc = inst.shape_config
        out.append({
            "id": inst.id,
            "account": acct["alias"],
            "name": inst.display_name,
            "shape": inst.shape,
            "ocpus": sc.ocpus if sc else None,
            "mem": sc.memory_in_gbs if sc else None,
            "state": inst.lifecycle_state,
            "ad": inst.availability_domain,
            "ip": pub,
            "subnet_id": subnet_id,
            "image_id": inst.image_id,
        })
    return out


def list_all_instances_sync():
    """List instances across all accounts. Each dict carries "account"."""
    out = []
    for acct in ACCOUNTS:
        try:
            out.extend(list_instances_sync(acct))
        except Exception as e:
            log.warning("list instances failed for account %s: %s", acct["alias"], e)
    return out


def find_instances_sync(query):
    """Search all accounts by name / id prefix / IP.

    Prefix "alias:" restricts the search to one account, e.g. "tokyo:srv-main".
    Returns matches, each carrying "account" (alias).
    """
    q = query.strip()
    acct_filter = None
    if ":" in q:
        maybe_alias, _, rest = q.partition(":")
        if maybe_alias in ACCOUNTS_BY_ALIAS and rest.strip():
            acct_filter = maybe_alias
            q = rest.strip()
    q = q.lower()
    if acct_filter:
        cands = list_instances_sync(ACCOUNTS_BY_ALIAS[acct_filter])
    else:
        cands = list_all_instances_sync()
    return [c for c in cands
            if q in c["name"].lower()
            or c["id"].lower().startswith(q)
            or q in c["ip"]]


def _midnight_utc_str(d):
    # Usage API (DAILY) requires midnight UTC with explicit ".000" fractions.
    # The SDK serializes datetimes via isoformat(), which drops ".000" when
    # microseconds are 0, so pass pre-formatted strings instead of datetimes.
    return d.strftime("%Y-%m-%dT00:00:00.000Z")


def balance_sync(acct):
    uc = oci.usage_api.UsageapiClient(_oci_cfg(acct))
    today = datetime.now(timezone.utc).date()
    end = datetime.combine(today + timedelta(days=1),
                           datetime.min.time(), tzinfo=timezone.utc)
    details = oci.usage_api.models.RequestSummarizedUsagesDetails(
        tenant_id=acct["tenancy"],
        time_usage_started=_midnight_utc_str(TRIAL_START),
        time_usage_ended=_midnight_utc_str(end),
        granularity="DAILY",
        group_by=["service"],
    )
    resp = uc.request_summarized_usages(details)
    return sum((it.computed_amount or 0.0) for it in resp.data.items)


def create_instance_sync(acct, cores, mem_gb):
    cc = _compute(acct)
    insts = list_instances_sync(acct)
    tmpl = None
    for c in insts:
        if c["ip"] == NEW_MACHINE_IP:
            tmpl = c
            break
    if tmpl is None:
        for c in insts:
            if c["shape"] == "VM.Standard.A1.Flex":
                tmpl = c
                break
    if tmpl is None:
        raise RuntimeError("找不到现有的 A1 实例做模板，请先在控制台建一台。")
    name = "big-%dc%dg-%s" % (cores, mem_gb,
                              datetime.now(timezone.utc).strftime("%m%d%H%M"))
    # Fresh SSH key pair for this instance. The private key (PEM) is sent
    # to the user via Telegram; the public key goes into the instance.
    priv_path, pubkey = generate_ssh_keypair(name)
    try:
        details = oci.core.models.LaunchInstanceDetails(
            compartment_id=acct["tenancy"],
            availability_domain=tmpl["ad"],
            shape="VM.Standard.A1.Flex",
            shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                ocpus=cores, memory_in_gbs=mem_gb),
            display_name=name,
            source_details=oci.core.models.InstanceSourceViaImageDetails(
                image_id=tmpl["image_id"], boot_volume_size_in_gbs=90),
            create_vnic_details=oci.core.models.CreateVnicDetails(
                subnet_id=tmpl["subnet_id"], assign_public_ip=True),
            metadata={"ssh_authorized_keys": pubkey},
        )
        inst = cc.launch_instance(details).data
    except Exception:
        # Launch failed -- the key is useless, remove it.
        try:
            os.remove(priv_path)
        except FileNotFoundError:
            pass
        raise
    # SSH user depends on the template image OS.
    ssh_user = "opc"
    try:
        img = cc.get_image(tmpl["image_id"]).data
        os_name = (img.operating_system or "").lower()
        if "ubuntu" in os_name:
            ssh_user = "ubuntu"
        elif "oracle" in os_name:
            ssh_user = "opc"
    except Exception as e:
        log.warning("get_image failed for %s: %s", tmpl["image_id"], e)
    return inst, priv_path, ssh_user


def terminate_sync(acct, instance_id):
    _compute(acct).terminate_instance(instance_id, preserve_boot_volume=False)


def instance_action_sync(acct, instance_id, action):
    _compute(acct).instance_action(instance_id, action)


def ipv6_for_instances_sync(acct, instance_ids):
    """Return {instance_id: [ipv6 addresses]} for the given instances.

    Read-only: lists IPv6 addresses assigned to each instance's VNICs.
    Does not create, modify or delete anything.
    """
    cc = _compute(acct)
    vcn = _vcn(acct)
    out = {}
    for iid in instance_ids:
        v6 = []
        try:
            atts = cc.list_vnic_attachments(acct["tenancy"], instance_id=iid).data
            for att in atts:
                try:
                    for ip6 in vcn.list_ipv6s(vnic_id=att.vnic_id).data:
                        if ip6.ip_address and ip6.ip_address not in v6:
                            v6.append(ip6.ip_address)
                except Exception as e:
                    log.warning("IPv6 lookup failed for VNIC %s: %s", att.vnic_id, e)
        except Exception as e:
            log.warning("VNIC lookup failed for %s: %s", iid, e)
        out[iid] = v6
    return out


# ---------------------------------------------------------------------------
# 新增：把网页后台才有的能力全部放进机器人（与 ocibox Java 版逻辑一致）
# 以下同步函数都在线程里跑（asyncio.to_thread），直接调 OCI Python SDK。
# ---------------------------------------------------------------------------

# 通用待确认态：短 token -> 参数 dict（内存态，机器人重启即失效）。
# Telegram callback_data 最长 64 字节，OCID 太长放不下，所以只传 token。
PENDING = {}

# 防扣费配额默认模板（与 ocibox OciQuotaService.DEFAULT_QUOTA_TEMPLATE 一致），
# {region} 会在注入时替换成账号所在区域。
QUOTA_TEMPLATE_DEFAULT = """zero compute-core quota standard-e4-core-count in tenancy
zero compute-core quota standard-e5-core-count in tenancy
zero compute-core quota gpu2-count in tenancy
zero compute-core quota gpu3-count in tenancy
zero compute-core quota gpu4-count in tenancy
zero compute-management quotas in tenancy
set compute-core quota standard-a1-core-count to 4 in tenancy where request.region = '{region}'
set compute-core quota standard-a1-core-regional-count to 4 in tenancy where request.region = '{region}'
set compute-memory quota standard-a1-memory-count to 24 in tenancy where request.region = '{region}'
set compute-memory quota standard-a1-memory-regional-count to 24 in tenancy where request.region = '{region}'
zero block-storage quotas in tenancy
set block-storage quota total-storage-gb to 200 in tenancy where request.region = '{region}'
set block-storage quota backup-count to 5 in tenancy where request.region = '{region}'
zero vcn quota reserved-public-ip-count in tenancy
zero load-balancer quotas in tenancy
zero object-storage quota storage-bytes in tenancy
zero email-delivery quotas in tenancy
zero dns quotas in tenancy
zero health-checks quotas in tenancy
zero database quotas in tenancy
zero analytics quotas in tenancy
zero streaming quotas in tenancy"""


def _vcn_client(acct):
    return oci.core.VirtualNetworkClient(_oci_cfg(acct))


def _block_client(acct):
    return oci.core.BlockstorageClient(_oci_cfg(acct))


def _nlb_client(acct):
    return oci.network_load_balancer.NetworkLoadBalancerClient(_oci_cfg(acct))


def _first_vnic(acct, instance_id):
    """返回实例第一块网卡的 (vnic_id, vnic 对象)。"""
    cc = _compute(acct)
    atts = cc.list_vnic_attachments(acct["tenancy"], instance_id=instance_id).data
    if not atts:
        raise RuntimeError("找不到该实例的网卡")
    vnic_id = atts[0].vnic_id
    vnic = _vcn_client(acct).get_vnic(vnic_id).data
    return vnic_id, vnic


def _ensure_igw(acct, vcn, vcn_id):
    """找一个可用的互联网网关，没有就新建一个，返回网关 OCID。"""
    for g in vcn.list_internet_gateways(acct["tenancy"], vcn_id=vcn_id).data:
        if g.lifecycle_state == "AVAILABLE" and g.is_enabled:
            return g.id
    igw = vcn.create_internet_gateway(oci.core.models.CreateInternetGatewayDetails(
        compartment_id=acct["tenancy"], vcn_id=vcn_id, is_enabled=True,
        display_name="ocibox-igw")).data
    return igw.id


def change_ip_sync(acct, instance_id):
    """换公网 IP：解绑/删掉旧的临时公网 IP，再申请一个新的。返回新 IP。"""
    vcn = _vcn_client(acct)
    vnic_id, _vnic = _first_vnic(acct, instance_id)
    privs = vcn.list_private_ips(vnic_id=vnic_id).data
    if not privs:
        raise RuntimeError("找不到私网 IP")
    private_ip_id = privs[0].id
    try:
        pub = vcn.get_public_ip_by_private_ip_id(
            oci.core.models.GetPublicIpByPrivateIpIdDetails(private_ip_id=private_ip_id)).data
        if pub.lifetime == "RESERVED":
            vcn.update_public_ip(pub.id, oci.core.models.UpdatePublicIpDetails(private_ip_id=""))
        else:
            vcn.delete_public_ip(pub.id)
    except Exception as e:
        log.warning("解绑旧 IP 时忽略异常: %s", e)
    for _ in range(20):
        try:
            vcn.get_public_ip_by_private_ip_id(
                oci.core.models.GetPublicIpByPrivateIpIdDetails(private_ip_id=private_ip_id))
            time.sleep(0.5)
        except Exception:
            break
    resp = vcn.create_public_ip(oci.core.models.CreatePublicIpDetails(
        compartment_id=acct["tenancy"], lifetime="EPHEMERAL", private_ip_id=private_ip_id))
    return resp.data.ip_address


def list_images_sync(acct, shape):
    """列出某机型可用的官方镜像（去重，按发布时间倒序）。"""
    cc = _compute(acct)
    imgs = cc.list_images(acct["tenancy"], shape=shape,
                          sort_by="TIMECREATED", sort_order="DESC", limit=200).data
    seen = set()
    out = []
    for img in imgs:
        os_name = img.operating_system
        ver = img.operating_system_version
        if not os_name or not ver:
            continue
        if img.base_image_id is not None:
            continue
        if "Custom" in os_name:
            continue
        key = os_name + "|" + ver
        if key in seen:
            continue
        seen.add(key)
        out.append({"os": os_name, "version": ver, "id": img.id,
                    "display": "%s %s" % (os_name, ver)})
    return out


def build_reinstall_user_data(pubkey):
    """重装用的 cloud-init：允许 root 用 SSH 密钥登录。返回 base64。"""
    safe_key = pubkey.replace("'", "''")
    lines = [
        "#cloud-config",
        "disable_root: false",
        "users:",
        "  - default",
        "  - name: root",
        "    lock_passwd: false",
        "    ssh_authorized_keys:",
        "      - '" + safe_key + "'",
        "runcmd:",
        "  - mkdir -p /etc/ssh/sshd_config.d",
        "  - sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin yes/g' /etc/ssh/sshd_config",
        "  - grep -q '^PermitRootLogin' /etc/ssh/sshd_config || echo 'PermitRootLogin yes' >> /etc/ssh/sshd_config",
        "  - systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || true",
    ]
    return base64.b64encode("\n".join(lines).encode("utf-8")).decode("ascii")


def reinstall_sync(acct, instance_id, image_id, pubkey):
    """重装系统：换引导卷镜像（保留实例本身与网卡/IP），注入新的 SSH 公钥。"""
    cc = _compute(acct)
    inst = cc.get_instance(instance_id).data
    metadata = dict(inst.metadata or {})
    metadata["ssh_authorized_keys"] = pubkey
    metadata["user_data"] = build_reinstall_user_data(pubkey)
    cc.update_instance(instance_id, oci.core.models.UpdateInstanceDetails(
        source_details=oci.core.models.UpdateInstanceSourceViaImageDetails(
            image_id=image_id, is_preserve_boot_volume_enabled=False),
        metadata=metadata))
    return True


def calc_subnet_ipv6_cidr(vcn_prefix, used_cidrs):
    """在 VCN 的 /56 前缀里找一个空闲的 /64 子网（与 Java 版算法一致）。"""
    try:
        base = ipaddress.IPv6Address(vcn_prefix.split("/")[0])
        base_int = int(base) & (((1 << 56) - 1) << 72)
        used = set()
        for u in (used_cidrs or []):
            try:
                used.add(int(ipaddress.IPv6Address(u.split("/")[0])))
            except Exception:
                pass
        for i in range(256):
            cand = ipaddress.IPv6Address(base_int | (i << 64))
            if int(cand) not in used:
                return str(cand) + "/64"
    except Exception as e:
        log.warning("calc ipv6 cidr failed: %s", e)
    return None


def enable_ipv6_sync(acct, instance_id):
    """给实例开启 IPv6：没有就给 VCN/子网配好前缀再分配地址。返回 IPv6 地址。"""
    vcn = _vcn_client(acct)
    vnic_id, vnic = _first_vnic(acct, instance_id)
    for ip6 in vcn.list_ipv6s(vnic_id=vnic_id).data:
        if ip6.lifecycle_state == "AVAILABLE":
            return ip6.ip_address
    subnet = vcn.get_subnet(vnic.subnet_id).data
    vcn_obj = vcn.get_vcn(subnet.vcn_id).data
    cidrs = list(vcn_obj.ipv6_cidr_blocks or [])
    if not cidrs:
        vcn.add_ipv6_vcn_cidr(vcn_obj.id, oci.core.models.AddVcnIpv6CidrDetails(
            is_oracle_gua_allocation_enabled=True))
        deadline = time.time() + 15
        while time.time() < deadline:
            time.sleep(1.5)
            vcn_obj = vcn.get_vcn(subnet.vcn_id).data
            cidrs = list(vcn_obj.ipv6_cidr_blocks or [])
            if cidrs:
                break
        if not cidrs:
            raise RuntimeError("为 VCN 分配 IPv6 前缀超时，请稍后重试")
    prefix = cidrs[0]
    sub_cidrs = list(subnet.ipv6_cidr_blocks or [])
    if not sub_cidrs:
        used = set()
        for s in vcn.list_subnets(acct["tenancy"], vcn_id=subnet.vcn_id).data:
            for c in (s.ipv6_cidr_blocks or []):
                used.add(c)
        target = calc_subnet_ipv6_cidr(prefix, used)
        if not target:
            raise RuntimeError("无法分配空闲的 /64 子网")
        vcn.add_ipv6_subnet_cidr(subnet.id, oci.core.models.AddSubnetIpv6CidrDetails(
            ipv6_cidr_block=target))
        deadline = time.time() + 20
        while time.time() < deadline:
            time.sleep(1.5)
            subnet = vcn.get_subnet(subnet.id).data
            sub_cidrs = list(subnet.ipv6_cidr_blocks or [])
            if sub_cidrs:
                break
        if not sub_cidrs:
            raise RuntimeError("为子网分配 IPv6 CIDR 超时，请稍后重试")
    try:
        rt_id = subnet.route_table_id or vcn_obj.default_route_table_id
        igw_id = _ensure_igw(acct, vcn, subnet.vcn_id)
        rt = vcn.get_route_table(rt_id).data
        rules = list(rt.route_rules or [])
        if not any(getattr(r, "destination", None) == "::/0" for r in rules):
            rules.append(oci.core.models.RouteRule(
                destination="::/0", destination_type="CIDR_BLOCK", network_entity_id=igw_id))
            vcn.update_route_table(rt_id, oci.core.models.UpdateRouteTableDetails(route_rules=rules))
    except Exception as e:
        log.warning("ipv6 route setup warning: %s", e)
    try:
        sl_ids = list(subnet.security_list_ids or []) or [vcn_obj.default_security_list_id]
        for sl_id in sl_ids:
            sl = vcn.get_security_list(sl_id).data
            ingress = list(sl.ingress_security_rules or [])
            egress = list(sl.egress_security_rules or [])
            changed = False
            if not any(r.source == "::/0" and str(r.protocol).lower() == "all" for r in ingress):
                ingress.append(oci.core.models.IngressSecurityRule(
                    source="::/0", protocol="all", is_stateless=False))
                changed = True
            if not any(r.destination == "::/0" and str(r.protocol).lower() == "all" for r in egress):
                egress.append(oci.core.models.EgressSecurityRule(
                    destination="::/0", protocol="all", is_stateless=False))
                changed = True
            if changed:
                vcn.update_security_list(sl_id, oci.core.models.UpdateSecurityListDetails(
                    ingress_security_rules=ingress, egress_security_rules=egress))
    except Exception as e:
        log.warning("ipv6 security setup warning: %s", e)
    res = vcn.create_ipv6(oci.core.models.CreateIpv6Details(
        vnic_id=vnic_id, display_name="ipv6-%d" % (int(time.time()) % 10000)))
    return res.data.ip_address


def disable_ipv6_sync(acct, instance_id):
    """删除网卡上全部 IPv6 地址，返回删除个数。"""
    vcn = _vcn_client(acct)
    vnic_id, _vnic = _first_vnic(acct, instance_id)
    n = 0
    for ip6 in vcn.list_ipv6s(vnic_id=vnic_id).data:
        try:
            vcn.delete_ipv6(ip6.id)
            n += 1
        except Exception as e:
            log.warning("delete ipv6 failed: %s", e)
    return n

def speed500_enable_sync(acct, instance_id):
    """开启 500Mbps 出站：建 NAT 网关 + 路由表 + 负载均衡，网卡走 NAT 路由。
    返回组合 IP 字符串（NLB 的 IP 为 NAT 出口，原公网 IP 保留）。"""
    cc = _compute(acct)
    vcn = _vcn_client(acct)
    nlb = _nlb_client(acct)
    tenancy = acct["tenancy"]
    inst = cc.get_instance(instance_id).data
    shape = inst.shape or ""
    if not ("E2.1.Micro" in shape or "A1.Flex" in shape or "A1" in shape):
        raise RuntimeError("该实例不支持 500Mbps（仅 AMD Micro 和 ARM Flex 免费实例）")
    vnic_id, vnic = _first_vnic(acct, instance_id)
    subnet = vcn.get_subnet(vnic.subnet_id).data
    vcn_id = subnet.vcn_id
    nat = None
    for g in vcn.list_nat_gateways(tenancy, vcn_id=vcn_id, lifecycle_state="AVAILABLE").data:
        nat = g
        break
    if nat is None:
        nat = vcn.create_nat_gateway(oci.core.models.CreateNatGatewayDetails(
            compartment_id=tenancy, vcn_id=vcn_id, display_name="nat-gateway-500m")).data
        deadline = time.time() + 180
        while time.time() < deadline:
            cur = vcn.get_nat_gateway(nat.id).data
            if cur.lifecycle_state == "AVAILABLE":
                nat = cur
                break
            time.sleep(2)
        else:
            raise RuntimeError("NAT 网关创建超时")
    rt = None
    for t in vcn.list_route_tables(tenancy, vcn_id=vcn_id, lifecycle_state="AVAILABLE").data:
        for r in (t.route_rules or []):
            if r.network_entity_id == nat.id and r.destination == "0.0.0.0/0":
                rt = t
                break
        if rt is not None:
            break
    if rt is None:
        rt = vcn.create_route_table(oci.core.models.CreateRouteTableDetails(
            compartment_id=tenancy, vcn_id=vcn_id, display_name="nat-route-500m",
            route_rules=[oci.core.models.RouteRule(
                destination="0.0.0.0/0", destination_type="CIDR_BLOCK",
                network_entity_id=nat.id)])).data
        deadline = time.time() + 120
        while time.time() < deadline:
            cur = vcn.get_route_table(rt.id).data
            if cur.lifecycle_state == "AVAILABLE":
                rt = cur
                break
            time.sleep(2)
    suffix = instance_id[-6:] if len(instance_id) > 6 else instance_id
    nlb_name = "nlb-500m-" + suffix
    for ex in nlb.list_network_load_balancers(tenancy).data.items:
        if ex.lifecycle_state == "DELETED":
            continue
        if ex.display_name and ex.display_name.startswith("nlb-500m"):
            try:
                nlb.delete_network_load_balancer(ex.id)
            except Exception:
                pass
            for _ in range(60):
                try:
                    st = nlb.get_network_load_balancer(ex.id).data.lifecycle_state
                    if st == "DELETED":
                        time.sleep(3)
                        break
                    time.sleep(2)
                except Exception:
                    time.sleep(3)
                    break
    nlb_obj = None
    created = False
    for attempt in range(3):
        try:
            nlb_obj = nlb.create_network_load_balancer(
                oci.network_load_balancer.models.CreateNetworkLoadBalancerDetails(
                    display_name=nlb_name, compartment_id=tenancy, is_private=False,
                    subnet_id=vnic.subnet_id,
                    listeners={"listener1": oci.network_load_balancer.models.ListenerDetails(
                        name="listener1", default_backend_set_name="backend1",
                        protocol="TCP_AND_UDP", port=0)},
                    backend_sets={"backend1": oci.network_load_balancer.models.BackendSetDetails(
                        is_preserve_source=False, is_fail_open=True, policy="TWO_TUPLE",
                        health_checker=oci.network_load_balancer.models.HealthChecker(
                            protocol="TCP", port=22),
                        backends=[oci.network_load_balancer.models.Backend(
                            target_id=instance_id, ip_address=vnic.private_ip, port=0, weight=1)])}
                )).data
            created = True
            break
        except oci.exceptions.ServiceError as e:
            if e.status == 400 and "LimitExceeded" in str(e):
                if attempt < 2:
                    time.sleep(6)
                    continue
                log.warning("NLB quota exceeded, skipping NLB creation")
                break
            raise
    if created and nlb_obj is not None:
        deadline = time.time() + 300
        while time.time() < deadline:
            cur = nlb.get_network_load_balancer(nlb_obj.id).data
            if cur.lifecycle_state == "ACTIVE":
                nlb_obj = cur
                break
            time.sleep(2)
        else:
            nlb_obj = nlb.get_network_load_balancer(nlb_obj.id).data
    vcn.update_vnic(vnic_id, oci.core.models.UpdateVnicDetails(
        skip_source_dest_check=True, route_table_id=rt.id))
    orig_ip = vnic.public_ip or "未知"
    pub = "出站500M(限额)"
    if created and nlb_obj is not None:
        pub = "未分配"
        for ip in (nlb_obj.ip_addresses or []):
            a = ip.ip_address
            if a and not (a.startswith("10.") or a.startswith("172.") or a.startswith("192.168.")):
                pub = a
                break
    return pub + " (NAT) / " + orig_ip + " (原)"


def speed500_disable_sync(acct, instance_id):
    """关闭 500Mbps：删掉关联的负载均衡，网卡恢复直连。返回原来的公网 IP。"""
    vcn = _vcn_client(acct)
    nlb = _nlb_client(acct)
    tenancy = acct["tenancy"]
    vnic_id, vnic = _first_vnic(acct, instance_id)
    suffix = instance_id[-6:] if len(instance_id) > 6 else instance_id
    target = "nlb-500m-" + suffix
    try:
        for ex in nlb.list_network_load_balancers(tenancy).data.items:
            if ex.lifecycle_state in ("DELETED", "DELETING"):
                continue
            hit = False
            if ex.display_name == target:
                hit = True
            elif ex.display_name and ex.display_name.startswith("nlb-500m"):
                try:
                    det = nlb.get_network_load_balancer(ex.id).data
                    for bs in (det.backend_sets or {}).values():
                        for b in (bs.backends or []):
                            if b.target_id == instance_id or (vnic.private_ip and b.ip_address == vnic.private_ip):
                                hit = True
                except Exception:
                    pass
            if hit:
                try:
                    nlb.delete_network_load_balancer(ex.id)
                except Exception as e:
                    log.warning("delete nlb failed: %s", e)
    except Exception as e:
        log.warning("list/delete nlb warning: %s", e)
    try:
        vcn.update_vnic(vnic_id, oci.core.models.UpdateVnicDetails(
            skip_source_dest_check=False, route_table_id=""))
    except Exception as e:
        log.warning("reset vnic warning: %s", e)
    for c in list_instances_sync(acct):
        if c["id"] == instance_id:
            return c["ip"] if c["ip"] != "-" else "未分配 IP"
    return "未分配 IP"


def routefix_sync(acct):
    """一键修复路由表：补互联网网关、默认路由 0.0.0.0/0、默认安全列表全放行。"""
    vcn = _vcn_client(acct)
    tenancy = acct["tenancy"]
    fixed_vcn = 0
    fixed_route = 0
    fixed_sl = 0
    problems = []
    for v in vcn.list_vcns(tenancy).data:
        if v.lifecycle_state != "AVAILABLE":
            continue
        try:
            igw_id = _ensure_igw(acct, vcn, v.id)
            rt = vcn.get_route_table(v.default_route_table_id).data
            rules = list(rt.route_rules or [])
            if not any(r.destination == "0.0.0.0/0" and r.network_entity_id == igw_id for r in rules):
                rules = [r for r in rules if r.destination != "0.0.0.0/0"]
                rules.append(oci.core.models.RouteRule(
                    destination="0.0.0.0/0", destination_type="CIDR_BLOCK", network_entity_id=igw_id))
                vcn.update_route_table(v.default_route_table_id,
                                       oci.core.models.UpdateRouteTableDetails(route_rules=rules))
                fixed_route += 1
            sl = vcn.get_security_list(v.default_security_list_id).data
            ingress = list(sl.ingress_security_rules or [])
            egress = list(sl.egress_security_rules or [])
            changed = False
            if not any(r.source == "0.0.0.0/0" and str(r.protocol).lower() == "all" for r in ingress):
                ingress.append(oci.core.models.IngressSecurityRule(
                    source="0.0.0.0/0", protocol="all", is_stateless=False))
                changed = True
            if not any(r.destination == "0.0.0.0/0" and str(r.protocol).lower() == "all" for r in egress):
                egress.append(oci.core.models.EgressSecurityRule(
                    destination="0.0.0.0/0", protocol="all", is_stateless=False))
                changed = True
            if changed:
                vcn.update_security_list(v.default_security_list_id,
                                         oci.core.models.UpdateSecurityListDetails(
                                             ingress_security_rules=ingress,
                                             egress_security_rules=egress))
                fixed_sl += 1
            fixed_vcn += 1
        except Exception as e:
            log.warning("routefix vcn %s failed: %s", v.id, e)
            problems.append(short_err(e))
    msg = "已检查 %d 个 VCN" % fixed_vcn
    if fixed_route:
        msg += "，修复默认路由 %d 处" % fixed_route
    if fixed_sl:
        msg += "，补全安全列表 %d 处" % fixed_sl
    if not fixed_route and not fixed_sl:
        msg += "，路由与安全列表本来就是对的，无需改动。"
    if problems:
        msg += "\n⚠️ 部分失败：" + "；".join(problems[:2])
    return msg


def openports_sync(acct):
    """开放全部端口：把所有安全列表的出入站规则替换为 0.0.0.0/0 与 ::/0 全部放行。
    返回更新的安全列表个数。注意：会替换掉原有规则。"""
    vcn = _vcn_client(acct)
    ident = oci.identity.IdentityClient(_oci_cfg(acct))
    tenancy = acct["tenancy"]
    comp_ids = [tenancy]
    try:
        comps = ident.list_compartments(tenancy, compartment_id_in_subtree=True,
                                        access_level="ANY").data
        for c in comps:
            if c.lifecycle_state == "ACTIVE":
                comp_ids.append(c.id)
    except Exception as e:
        log.warning("list compartments failed: %s", e)
    ingress = [
        oci.core.models.IngressSecurityRule(source="0.0.0.0/0", protocol="all", is_stateless=False),
        oci.core.models.IngressSecurityRule(source="::/0", protocol="all", is_stateless=False),
    ]
    egress = [
        oci.core.models.EgressSecurityRule(destination="0.0.0.0/0", protocol="all", is_stateless=False),
        oci.core.models.EgressSecurityRule(destination="::/0", protocol="all", is_stateless=False),
    ]
    updated = 0
    errors = []
    for comp in comp_ids:
        try:
            for v in vcn.list_vcns(comp).data:
                if v.lifecycle_state in ("TERMINATED", "TERMINATING"):
                    continue
                for sl in vcn.list_security_lists(comp, vcn_id=v.id).data:
                    if sl.lifecycle_state in ("TERMINATED", "TERMINATING"):
                        continue
                    vcn.update_security_list(sl.id, oci.core.models.UpdateSecurityListDetails(
                        ingress_security_rules=ingress, egress_security_rules=egress))
                    updated += 1
        except Exception as e:
            errors.append(short_err(e))
    if updated == 0:
        raise RuntimeError("未能更新任何安全列表。" + ("；".join(errors) if errors else "该区域可能没有 VCN。"))
    return updated


def boot_volumes_sync(acct):
    """列出全部引导卷：名字、大小、状态、挂在哪台机子上。"""
    cc = _compute(acct)
    bs = _block_client(acct)
    tenancy = acct["tenancy"]
    ident = oci.identity.IdentityClient(_oci_cfg(acct))
    ads = [ad.name for ad in ident.list_availability_domains(tenancy).data]
    names = {c["id"]: c["name"] for c in list_instances_sync(acct)}
    out = []
    for ad in ads:
        atts = {}
        for a in cc.list_boot_volume_attachments(ad, tenancy).data:
            if a.lifecycle_state != "DETACHED":
                atts[a.boot_volume_id] = a
        for bv in bs.list_boot_volumes(compartment_id=tenancy, availability_domain=ad).data:
            if bv.lifecycle_state == "TERMINATED":
                continue
            att = atts.get(bv.id)
            out.append({
                "id": bv.id,
                "account": acct["alias"],
                "name": bv.display_name or "未命名",
                "size": bv.size_in_gbs,
                "state": bv.lifecycle_state,
                "ad": bv.availability_domain,
                "attachment_id": att.id if att else None,
                "instance_id": att.instance_id if att else None,
                "attached_to": names.get(att.instance_id, "") if att else "",
            })
    return out


def detach_volume_sync(acct, attachment_id):
    _compute(acct).detach_boot_volume(attachment_id)
    return True


def delete_volume_sync(acct, volume_id):
    _block_client(acct).delete_boot_volume(volume_id)
    return True


def expand_volume_sync(acct, volume_id, size_gb):
    _block_client(acct).update_boot_volume(
        volume_id, oci.core.models.UpdateBootVolumeDetails(size_in_gbs=size_gb))
    return True


def clean_volumes_sync(acct):
    """删除全部未挂载且状态为 AVAILABLE 的孤立引导卷，返回删除个数。"""
    deleted = 0
    for bv in boot_volumes_sync(acct):
        if not bv["attached_to"] and str(bv["state"]).upper() == "AVAILABLE":
            try:
                delete_volume_sync(acct, bv["id"])
                deleted += 1
            except Exception as e:
                log.warning("clean volume %s failed: %s", bv["id"], e)
    return deleted


def traffic_sync(acct):
    """当月出站流量（GB），监控接口 oci_vcn 的 VnicToNetworkBytes 求和。失败返回 -1。"""
    ident = oci.identity.IdentityClient(_oci_cfg(acct))
    tenancy = acct["tenancy"]
    try:
        regions = [r.region_name for r in ident.list_region_subscriptions(tenancy).data]
    except Exception:
        regions = [acct["region"]]
    if not regions:
        regions = [acct["region"]]
    now = datetime.now(timezone.utc)
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    total = 0.0
    ok = False
    failed = False
    for region in regions:
        for attempt in range(3):
            try:
                mc = oci.monitoring.MonitoringClient({**_oci_cfg(acct), "region": region})
                resp = mc.summarize_metrics_data(
                    tenancy,
                    oci.monitoring.models.SummarizeMetricsDataDetails(
                        namespace="oci_vcn",
                        query="VnicToNetworkBytes[1h].sum()",
                        start_time=start, end_time=now),
                    compartment_id_in_subtree=True)
                for item in resp.data:
                    for dp in (item.aggregated_datapoints or []):
                        total += dp.value or 0.0
                ok = True
                break
            except Exception as e:
                if attempt < 2:
                    time.sleep(2 * (attempt + 1))
                else:
                    log.warning("traffic region %s failed: %s", region, e)
                    failed = True
    if not ok or (failed and total <= 0):
        return -1.0
    return total / (1024.0 ** 3)


def quota_status_sync(acct):
    """防扣费配额策略是否已注入。"""
    qc = oci.limits.QuotasClient(_oci_cfg(acct))
    for q in qc.list_quotas(acct["tenancy"]).data:
        if q.name == "Strict_Always_Free_Quota":
            return {"exists": True, "id": q.id, "state": q.lifecycle_state}
    return {"exists": False}


def quota_inject_sync(acct):
    """注入防扣费配额：只允许免费层资源，其他付费资源会被配额拦住。"""
    qc = oci.limits.QuotasClient(_oci_cfg(acct))
    tenancy = acct["tenancy"]
    region = acct["region"]
    try:
        st = quota_status_sync(acct)
        if st["exists"]:
            qc.delete_quota(st["id"])
    except Exception as e:
        log.warning("delete old quota warning: %s", e)
    statements = [s.strip() for s in QUOTA_TEMPLATE_DEFAULT.replace("{region}", region).split("\n")
                  if s.strip()]
    if not statements:
        raise RuntimeError("配额模板为空")
    qc.create_quota(oci.limits.models.CreateQuotaDetails(
        compartment_id=tenancy, name="Strict_Always_Free_Quota",
        description="Force tenancy to use only free tier resources in " + region +
                    " and block everything else. (Managed by OCI-Manager)",
        statements=statements))
    return True


def quota_delete_sync(acct):
    """解除防扣费配额锁定。"""
    qc = oci.limits.QuotasClient(_oci_cfg(acct))
    st = quota_status_sync(acct)
    if not st["exists"]:
        return False
    qc.delete_quota(st["id"])
    return True


def _rename_sync(acct, instance_id, new_name):
    _compute(acct).update_instance(
        instance_id, oci.core.models.UpdateInstanceDetails(display_name=new_name))
    return True

HELP_TEXT = (
    "甲骨文管机机器人（3 个账号：frankfurt / tokyo / tokyo-new）\n\n"
    "/instances — 列出所有实例（按账号分组）\n"
    "/balance — 查各账号试用金/费用\n"
    "/traffic — 查各账号当月出站流量（免费 10TB/月）\n"
    "/create [核数] [内存GB] [账号] — 建一台 A1 大机子（不填默认拉满可用额度），会先让你选账号、再确认，建好后把 SSH 私钥（PEM 文件）发给你\n"
    "/delete <名字或IP> — 删一台机子（会先让你确认）\n"
    "/start <名字或IP> — 开机\n"
    "/stop <名字或IP> — 关机\n"
    "/reboot <名字或IP> — 重启\n"
    "/rename <名字或IP> <新名字> — 改名\n"
    "/changeip <名字或IP> — 换公网 IP（会先让你确认）\n"
    "/reinstall <名字或IP> — 重装系统（选镜像、会先让你确认，装好发新 SSH 私钥）\n"
    "/ipv6 [名字或IP] — 查机子的 IPv6 地址（不填就是全部，只查不改）\n"
    "/ipv6 <名字或IP> on|off — 给机子开启/关闭 IPv6\n"
    "/speed <名字或IP> on|off — 开启/关闭 500Mbps 出站（NAT+负载均衡）\n"
    "/routefix [账号] — 修复该账号的路由表、网关与安全列表\n"
    "/openports [账号] — 开放该账号的全部端口（会替换现有安全列表规则，先确认）\n"
    "/volumes — 管理各账号引导卷（查看、分离、删除、扩容、清理闲置）\n"
    "/quota — 查看/注入/解除各账号防扣费配额\n"
    "/help — 显示这个帮助\n\n"
    "名字前面加「账号:」可以只在那个账号里找，例如 /delete tokyo:srv-main。\n"
    "试用金 €250（法兰克福），2026-11-28 到期，建的大机子记得在到期前删掉。"
)


def fmt_instance(c):
    return ("• {name}\n  {shape} {ocpus}核/{mem}GB · {state}\n  IP: {ip} · {ad}".format(
        name=c["name"], shape=c["shape"], ocpus=c["ocpus"], mem=c["mem"],
        state=c["state"], ip=c["ip"], ad=c["ad"]))


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if context.args:
        await cmd_power(update, context, "START")
        return
    if not await is_owner(update):
        await deny(update)
        return
    await update.message.reply_text("你好，主人。甲骨文管机机器人已就绪。\n\n" + HELP_TEXT)


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    await update.message.reply_text(HELP_TEXT)


async def cmd_instances(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    msg = await update.message.reply_text("正在查实例…")
    try:
        insts = await asyncio.to_thread(list_all_instances_sync)
    except Exception as e:
        await msg.edit_text("查询失败：%s" % short_err(e))
        return
    if not insts:
        await msg.edit_text("三个账号下都没有实例。")
        return
    groups = []
    for acct in ACCOUNTS:
        mine = [c for c in insts if c["account"] == acct["alias"]]
        if not mine:
            continue
        groups.append("【%s】（%d 台）\n\n%s" % (
            acct["alias"], len(mine),
            "\n\n".join(fmt_instance(c) for c in mine)))
    await msg.edit_text("实例列表：\n\n" + "\n\n".join(groups))


async def cmd_balance(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    msg = await update.message.reply_text("正在查各账号费用…")
    lines = []
    for acct in ACCOUNTS:
        try:
            used = await asyncio.to_thread(balance_sync, acct)
        except Exception as e:
            lines.append("【%s】查询失败：%s" % (acct["alias"], short_err(e)))
            continue
        if acct["alias"] == "frankfurt":
            remaining = TRIAL_TOTAL_EUR - used
            lines.append(
                "【frankfurt】试用金\n总额：€%.2f\n已用：€%.2f\n剩余：€%.2f\n到期：%s"
                % (TRIAL_TOTAL_EUR, used, remaining, TRIAL_EXPIRY))
        else:
            lines.append("【%s】自 2026-10-30 起累计费用：€%.2f"
                         % (acct["alias"], used))
    await msg.edit_text("\n\n".join(lines) + "\n\n（账单数据约延迟一天）")


async def _create_defaults(acct):
    """(avail_cores, avail_mem) for one account, from its A1 instances."""
    insts = await asyncio.to_thread(list_instances_sync, acct)
    used_cores = sum(c["ocpus"] or 0 for c in insts if c["shape"] == "VM.Standard.A1.Flex")
    used_mem = sum(c["mem"] or 0 for c in insts if c["shape"] == "VM.Standard.A1.Flex")
    return max(0, A1_CORE_CAP - used_cores), max(0, A1_MEM_CAP_GB - used_mem)


async def _create_confirm_view(acct, cores, mem):
    """Return (text, keyboard) for the create-confirm screen, or (error, None)."""
    try:
        avail_cores, avail_mem = await _create_defaults(acct)
    except Exception as e:
        return "查实例失败：%s" % short_err(e), None
    if cores <= 0 or mem <= 0:
        return ("可用额度不够了（%s 剩余 %d 核 / %dGB）。"
                % (acct["alias"], avail_cores, avail_mem)), None
    if cores > avail_cores or mem > avail_mem:
        return ("超额度了：%s 现在剩余 %d 核 / %dGB，你要 %d 核 / %dGB。"
                % (acct["alias"], avail_cores, avail_mem, cores, mem)), None
    if mem < cores or mem > 64 * cores:
        return "内存要在每核 1~64GB 之间。", None
    kb = InlineKeyboardMarkup([[
        InlineKeyboardButton("✅ 确认创建", callback_data="create_ok:%s:%d:%d" % (acct["alias"], cores, mem)),
        InlineKeyboardButton("❌ 取消", callback_data="create_no"),
    ]])
    text = ("准备新建 A1 实例：\n账号：%s\n核数：%d 核\n内存：%dGB\n镜像：跟现有机器一样\n"
            "启动盘：90GB\n区域：%s\n\n建好后会把这台机子的 SSH 私钥（PEM 文件）发给你，凭它登录，妥善保存。\n确认创建吗？"
            % (acct["alias"], cores, mem, acct["region"]))
    return text, kb


async def cmd_create(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    args = list(context.args)
    alias = None
    for a in args:
        if a in ACCOUNTS_BY_ALIAS:
            alias = a
            args.remove(a)
            break
    cores = None
    mem = None
    if len(args) >= 1:
        try:
            cores = int(args[0])
        except ValueError:
            await update.message.reply_text("核数要填数字，例如：/create 8 48")
            return
    if len(args) >= 2:
        try:
            mem = int(args[1])
        except ValueError:
            await update.message.reply_text("内存要填数字（GB），例如：/create 8 48")
            return
    if alias is None:
        rows = []
        for acct in ACCOUNTS:
            rows.append([InlineKeyboardButton(
                "🖥️ %s（%s）" % (acct["alias"], acct["region"]),
                callback_data="create_pick:%s:%s:%s" % (
                    acct["alias"],
                    "" if cores is None else str(cores),
                    "" if mem is None else str(mem)))])
        rows.append([InlineKeyboardButton("❌ 取消", callback_data="create_no")])
        await update.message.reply_text(
            "要在哪個账号建 A1 大机子？%s" % (
                "（%d 核 / %dGB）" % (cores, mem) if cores and mem else ""),
            reply_markup=InlineKeyboardMarkup(rows))
        return
    acct = get_account(alias)
    if cores is None or mem is None:
        try:
            avail_cores, avail_mem = await _create_defaults(acct)
        except Exception as e:
            await update.message.reply_text("查实例失败：%s" % short_err(e))
            return
        cores = avail_cores
        mem = min(6 * cores, avail_mem) if cores else 0
    text, kb = await _create_confirm_view(acct, cores, mem)
    if kb is None:
        await update.message.reply_text(text)
        return
    await update.message.reply_text(text, reply_markup=kb)


async def cmd_delete(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    if not context.args:
        await update.message.reply_text("用法：/delete <名字或IP>，例如：/delete 130.61.117.250")
        return
    query = " ".join(context.args)
    try:
        hits = await asyncio.to_thread(find_instances_sync, query)
    except Exception as e:
        await update.message.reply_text("查询失败：%s" % short_err(e))
        return
    if not hits:
        await update.message.reply_text("没找到匹配「%s」的实例。" % query)
        return
    if len(hits) > 1:
        await update.message.reply_text("匹配到多个：\n" + "\n".join(
            "%s（%s）[%s]" % (c["name"], c["ip"], c["account"]) for c in hits) + "\n请说得更具体一点。")
        return
    c = hits[0]
    token = secrets.token_hex(4)
    PENDING_DELETES[token] = {"acct": c["account"], "id": c["id"]}
    kb = InlineKeyboardMarkup([[
        InlineKeyboardButton("✅ 确认删除", callback_data="delete_ok:%s" % token),
        InlineKeyboardButton("❌ 取消", callback_data="delete_no"),
    ]])
    await update.message.reply_text(
        "确认删除这台吗？删了就没了，数据不保留。\n\n%s" % fmt_instance(c),
        reply_markup=kb)


async def cmd_power(update: Update, context: ContextTypes.DEFAULT_TYPE, action):
    if not await is_owner(update):
        await deny(update)
        return
    if not context.args:
        verb = "start" if action == "START" else "stop"
        await update.message.reply_text("用法：/%s <名字或IP>" % verb)
        return
    query = " ".join(context.args)
    try:
        hits = await asyncio.to_thread(find_instances_sync, query)
    except Exception as e:
        await update.message.reply_text("查询失败：%s" % short_err(e))
        return
    if not hits:
        await update.message.reply_text("没找到匹配「%s」的实例。" % query)
        return
    if len(hits) > 1:
        await update.message.reply_text("匹配到多个，请说得更具体一点（名字前加「账号:」，例如 tokyo:名字）。")
        return
    c = hits[0]
    try:
        await asyncio.to_thread(instance_action_sync, get_account(c["account"]), c["id"], action)
    except Exception as e:
        await update.message.reply_text("操作失败：%s" % short_err(e))
        return
    await update.message.reply_text("已对 %s 执行%s。" % (c["name"], "开机" if action == "START" else "关机"))


async def cmd_stop(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await cmd_power(update, context, "STOP")


async def _resolve_one(update, query):
    """按名字/IP 找到唯一一台实例；返回 (instance_dict, error_text)。"""
    try:
        hits = await asyncio.to_thread(find_instances_sync, query)
    except Exception as e:
        return None, "查询失败：%s" % short_err(e)
    if not hits:
        return None, "没找到匹配「%s」的实例。" % query
    if len(hits) > 1:
        return None, "匹配到多个：\n" + "\n".join(
            "%s（%s）[%s]" % (c["name"], c["ip"], c["account"]) for c in hits) + "\n请说得更具体一点。"
    return hits[0], None


async def cmd_changeip(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    if not context.args:
        await update.message.reply_text("用法：/changeip <名字或IP>，例如：/changeip srv-main")
        return
    c, err = await _resolve_one(update, " ".join(context.args))
    if err:
        await update.message.reply_text(err)
        return
    tok = secrets.token_hex(4)
    PENDING[tok] = {"kind": "changeip", "acct": c["account"], "id": c["id"], "name": c["name"], "ip": c["ip"]}
    kb = InlineKeyboardMarkup([[
        InlineKeyboardButton("✅ 确认更换", callback_data="cip_ok:" + tok),
        InlineKeyboardButton("❌ 取消", callback_data="cip_no"),
    ]])
    await update.message.reply_text(
        "确认更换公网 IP 吗？\n\n%s\n当前 IP：%s\n\n换完后旧 IP 立即失效，要用新 IP 重新连 SSH。" % (fmt_instance(c), c["ip"]),
        reply_markup=kb)


async def cmd_reboot(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    if not context.args:
        await update.message.reply_text("用法：/reboot <名字或IP>，例如：/reboot srv-main")
        return
    c, err = await _resolve_one(update, " ".join(context.args))
    if err:
        await update.message.reply_text(err)
        return
    try:
        await asyncio.to_thread(instance_action_sync, get_account(c["account"]), c["id"], "SOFTRESET")
    except Exception as e:
        await update.message.reply_text("重启失败：%s" % short_err(e))
        return
    await update.message.reply_text("已对 %s 执行重启（软重启）。" % c["name"])


async def cmd_rename(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    if len(context.args) < 2:
        await update.message.reply_text("用法：/rename <名字或IP> <新名字>，例如：/rename srv-main srv-main-2")
        return
    new_name = context.args[-1].strip()
    query = " ".join(context.args[:-1])
    if not new_name or len(new_name) > 255 or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in new_name):
        await update.message.reply_text("新名字不合法（不能为空、不能超过 255 字符、不能含控制字符）。")
        return
    c, err = await _resolve_one(update, query)
    if err:
        await update.message.reply_text(err)
        return
    try:
        await asyncio.to_thread(_rename_sync, get_account(c["account"]), c["id"], new_name)
    except Exception as e:
        await update.message.reply_text("重命名失败：%s" % short_err(e))
        return
    await update.message.reply_text("已把 %s 改名为 %s。" % (c["name"], new_name))


async def cmd_reinstall(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    if not context.args:
        await update.message.reply_text("用法：/reinstall <名字或IP>，例如：/reinstall srv-main")
        return
    c, err = await _resolve_one(update, " ".join(context.args))
    if err:
        await update.message.reply_text(err)
        return
    msg = await update.message.reply_text("正在查该机型的可选镜像…")
    try:
        images = await asyncio.to_thread(list_images_sync, get_account(c["account"]), c["shape"])
    except Exception as e:
        await msg.edit_text("查镜像失败：%s" % short_err(e))
        return
    if not images:
        await msg.edit_text("没找到该机型可用的官方镜像。")
        return
    tok = secrets.token_hex(4)
    PENDING[tok] = {"kind": "reinst", "acct": c["account"], "id": c["id"], "name": c["name"], "images": images[:8]}
    rows = []
    for i, img in enumerate(images[:8]):
        rows.append([InlineKeyboardButton("🐧 " + img["display"],
                                          callback_data="reinst_img:%s:%d" % (tok, i))])
    rows.append([InlineKeyboardButton("❌ 取消", callback_data="reinst_no")])
    await msg.edit_text(
        "💿 给 %s 重装系统\n\n⚠️ 重装会格式化引导卷，机器上所有数据都会清空！\n重装后会生成一把新的 SSH 密钥发给你。\n\n请选择要安装的官方镜像：" % c["name"],
        reply_markup=InlineKeyboardMarkup(rows))


async def _reinstall_execute(q, tok):
    """重装确认后执行：生成新 SSH 密钥、换镜像、发私钥。"""
    p = PENDING.get(tok)
    if not p:
        await q.edit_message_text("这个确认已经失效了（机器人重启过或超时），请重新发 /reinstall 再确认一次。")
        return
    images = p.get("images") or []
    idx = p.get("img_idx", 0)
    if idx >= len(images):
        await q.edit_message_text("镜像选择已失效，请重新发 /reinstall。")
        return
    img = images[idx]
    safe_name = "".join(ch if (ch.isalnum() or ch in "_.-") else "_" for ch in p["name"])
    key_name = "%s-reinst-%s" % (safe_name, secrets.token_hex(3))
    await q.edit_message_text("⏳ 正在重装 %s 为 %s…\n\n正在替换引导卷，稍后会把新的 SSH 私钥发给你。" % (p["name"], img["display"]))
    try:
        priv_path, pubkey = await asyncio.to_thread(generate_ssh_keypair, key_name)
    except Exception as e:
        await q.edit_message_text("生成 SSH 密钥失败：%s" % short_err(e))
        return
    try:
        await asyncio.to_thread(reinstall_sync, get_account(p["acct"]), p["id"], img["id"], pubkey)
    except Exception as e:
        try:
            os.remove(priv_path)
        except FileNotFoundError:
            pass
        await q.edit_message_text("重装失败：%s\n\n如果是配额不足（QuotaExceeded），先用 /volumes 清理闲置引导卷再试。" % short_err(e))
        return
    await q.edit_message_text(
        "✅ 已提交重装：%s\n镜像：%s\n\n机器正在用新系统启动，稍后会把新的 SSH 私钥发给你。" % (p["name"], img["display"]))
    try:
        with open(priv_path, "rb") as _f:
            await q.message.reply_document(
                document=_f,
                filename="%s-reinst.pem" % safe_name,
                caption="这是重装后 %s 的新 SSH 私钥（PEM），请妥善保存，不要发给别人。\n新系统启动需要几分钟，启动后用这把钥匙登录（默认用户按镜像而定，一般是 ubuntu 或 opc）。" % p["name"])
    except Exception as _e:
        await q.message.reply_text(
            "重装成功，但发送私钥文件失败：%s\n私钥已从服务器删除，请联系管理员。" % short_err(_e))
    finally:
        try:
            os.remove(priv_path)
        except FileNotFoundError:
            pass


async def cmd_speed(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    if len(context.args) < 2 or context.args[-1].lower() not in ("on", "off"):
        await update.message.reply_text(
            "用法：/speed <名字或IP> on|off\n\n开：给实例接 NAT 网关 + 负载均衡，出站提到 500Mbps。\n关：拆掉负载均衡，恢复原来的直连 IP。")
        return
    action = context.args[-1].lower()
    c, err = await _resolve_one(update, " ".join(context.args[:-1]))
    if err:
        await update.message.reply_text(err)
        return
    tok = secrets.token_hex(4)
    PENDING[tok] = {"kind": "speed", "acct": c["account"], "id": c["id"], "name": c["name"], "action": action}
    verb = "开启" if action == "on" else "关闭"
    kb = InlineKeyboardMarkup([[
        InlineKeyboardButton("✅ 确认%s" % verb, callback_data="spd_ok:" + tok),
        InlineKeyboardButton("❌ 取消", callback_data="spd_no"),
    ]])
    if action == "on":
        note = "开启后会创建 NAT 网关和负载均衡（NLB），出站走 NAT，提到 500Mbps；原来那个公网 IP 还在，但出站会走 NLB 的 IP。过程需要几分钟。"
    else:
        note = "关闭后会删除负载均衡，网卡恢复直连，回到原来的公网 IP。"
    await update.message.reply_text(
        "确认给 %s %s 500Mbps 吗？\n\n%s" % (c["name"], verb, note), reply_markup=kb)


async def cmd_routefix(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    alias = None
    for a in context.args:
        if a in ACCOUNTS_BY_ALIAS:
            alias = a
            break
    if alias is None:
        rows = []
        for acct in ACCOUNTS:
            rows.append([InlineKeyboardButton(
                "🖥️ %s（%s）" % (acct["alias"], acct["region"]),
                callback_data="rt_pick:" + acct["alias"])])
        rows.append([InlineKeyboardButton("❌ 取消", callback_data="rt_no")])
        await update.message.reply_text(
            "要修复哪個账号的路由表？", reply_markup=InlineKeyboardMarkup(rows))
        return
    kb = InlineKeyboardMarkup([[
        InlineKeyboardButton("✅ 确认修复", callback_data="rt_ok:" + alias),
        InlineKeyboardButton("❌ 取消", callback_data="rt_no"),
    ]])
    await update.message.reply_text(
        "确认一键修复【%s】的路由表吗？\n\n会检查每个 VCN：没有互联网网关就新建一个，默认路由表补上 0.0.0.0/0 走网关，默认安全列表补上 0.0.0.0/0 全部放行。" % alias,
        reply_markup=kb)


async def cmd_openports(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    alias = None
    for a in context.args:
        if a in ACCOUNTS_BY_ALIAS:
            alias = a
            break
    if alias is None:
        rows = []
        for acct in ACCOUNTS:
            rows.append([InlineKeyboardButton(
                "🖥️ %s（%s）" % (acct["alias"], acct["region"]),
                callback_data="op_pick:" + acct["alias"])])
        rows.append([InlineKeyboardButton("❌ 取消", callback_data="op_no")])
        await update.message.reply_text(
            "要开放哪個账号的全部端口？", reply_markup=InlineKeyboardMarkup(rows))
        return
    kb = InlineKeyboardMarkup([[
        InlineKeyboardButton("✅ 确认放行", callback_data="op_ok:" + alias),
        InlineKeyboardButton("❌ 取消", callback_data="op_no"),
    ]])
    await update.message.reply_text(
        "确认开放【%s】的全部端口吗？\n\n⚠️ 会把该账号所有安全列表的出入站规则替换成 0.0.0.0/0 与 ::/0 全部放行，原来的自定义规则会被覆盖。" % alias,
        reply_markup=kb)


async def _volumes_list_view():
    """返回（引导卷列表文本，键盘）。"""
    vols = []
    for acct in ACCOUNTS:
        try:
            vols.extend(await asyncio.to_thread(boot_volumes_sync, acct))
        except Exception as e:
            log.warning("list volumes failed for account %s: %s", acct["alias"], e)
    if not vols:
        return "💿 三个账号下都没有引导卷。", InlineKeyboardMarkup([[
            InlineKeyboardButton("🔄 刷新", callback_data="vol_list")]])
    lines = ["💿 【引导卷】（共 %d 个）\n" % len(vols)]
    rows = []
    for acct in ACCOUNTS:
        mine = [v for v in vols if v["account"] == acct["alias"]]
        if not mine:
            continue
        lines.append("【%s】（%d 个）" % (acct["alias"], len(mine)))
        for v in mine:
            tok = secrets.token_hex(4)
            PENDING[tok] = {"kind": "vol", "acct": v["account"], "id": v["id"], "name": v["name"],
                            "size": v["size"], "state": v["state"],
                            "attachment_id": v["attachment_id"],
                            "attached_to": v["attached_to"]}
            where = ("挂在 %s" % v["attached_to"]) if v["attached_to"] else "闲置"
            lines.append("• %s — %sGB · %s · %s" % (v["name"], v["size"], v["state"], where))
            rows.append([InlineKeyboardButton(
                "💿 %s（%sGB · %s）" % (v["name"][:18], v["size"], "闲置" if not v["attached_to"] else "已挂载"),
                callback_data="vol_sel:" + tok)])
    rows.append([InlineKeyboardButton("🧹 清理全部闲置卷", callback_data="vol_clean"),
                 InlineKeyboardButton("🔄 刷新", callback_data="vol_list")])
    return "\n".join(lines), InlineKeyboardMarkup(rows)


async def cmd_volumes(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    msg = await update.message.reply_text("正在查引导卷…")
    try:
        text, kb = await _volumes_list_view()
    except Exception as e:
        await msg.edit_text("查询失败：%s" % short_err(e))
        return
    await msg.edit_text(text, reply_markup=kb)


async def _volume_detail_view(tok):
    """返回（单个引导卷详情文本，键盘）。"""
    p = PENDING.get(tok)
    if not p:
        return None, None
    attached = bool(p.get("attached_to"))
    text = ("💿 【引导卷详情】\n\n"
            "📛 名称：%s\n"
            "💾 大小：%sGB\n"
            "📌 状态：%s\n"
            "🔗 挂载：%s\n" % (
                p["name"], p["size"], p["state"],
                ("挂在 " + p["attached_to"]) if attached else "闲置（未挂载）"))
    rows = []
    if attached:
        text += "\n分离前请先把机子关机（/stop），否则分离会失败。"
        rows.append([InlineKeyboardButton("🔌 分离该卷", callback_data="vol_detach:" + tok)])
    else:
        rows.append([InlineKeyboardButton("🗑️ 删除该卷", callback_data="vol_del:" + tok)])
    sizes = [s for s in (100, 150, 200, 300) if s > int(p["size"])]
    if sizes:
        r = []
        for s in sizes:
            r.append(InlineKeyboardButton("扩到 %dG" % s, callback_data="vol_exp:%s:%d" % (tok, s)))
        rows.append(r)
    rows.append([InlineKeyboardButton("🔙 返回列表", callback_data="vol_list")])
    return text, InlineKeyboardMarkup(rows)


async def cmd_traffic(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    msg = await update.message.reply_text("正在查各账号当月出站流量…")
    lines = ["📊 当月出站流量（各账号）\n"]
    for acct in ACCOUNTS:
        try:
            gb = await asyncio.to_thread(traffic_sync, acct)
        except Exception as e:
            lines.append("【%s】查询失败：%s" % (acct["alias"], short_err(e)))
            continue
        if gb < 0:
            lines.append("【%s】查询失败（监控接口没返回数据）。" % acct["alias"])
            continue
        pct = gb / 10240 * 100
        warn = " ⚠️ 快到免费额度了，注意用量。" if pct >= 90 else ""
        lines.append("【%s】已用：%.2f GB / 10240 GB（%.1f%%%s）" % (acct["alias"], gb, pct, warn))
    await msg.edit_text("\n".join(lines))


async def cmd_quota(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    msg = await update.message.reply_text("正在查各账号配额策略…")
    lines = ["🛡️ 防扣费配额（各账号）\n"]
    rows = []
    for acct in ACCOUNTS:
        try:
            st = await asyncio.to_thread(quota_status_sync, acct)
        except Exception as e:
            lines.append("【%s】查询失败：%s" % (acct["alias"], short_err(e)))
            continue
        if st["exists"]:
            lines.append("【%s】已注入（状态：%s），只允许免费层资源。" % (acct["alias"], st["state"]))
            rows.append([InlineKeyboardButton("🔓 %s 解除配额锁定" % acct["alias"], callback_data="q_del:" + acct["alias"])])
        else:
            lines.append("【%s】未注入。注入后只允许免费层资源，防止意外扣费。" % acct["alias"])
            rows.append([InlineKeyboardButton("🛡️ %s 注入防扣费配额" % acct["alias"], callback_data="q_inj:" + acct["alias"])])
    await msg.edit_text("\n".join(lines), reply_markup=InlineKeyboardMarkup(rows))


async def cmd_ipv6(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_owner(update):
        await deny(update)
        return
    args = context.args
    if args and args[-1].lower() in ("on", "off"):
        action = args[-1].lower()
        query = " ".join(args[:-1])
        if not query:
            await update.message.reply_text("用法：/ipv6 <名字或IP> on|off")
            return
        c, err = await _resolve_one(update, query)
        if err:
            await update.message.reply_text(err)
            return
        tok = secrets.token_hex(4)
        PENDING[tok] = {"kind": "ipv6", "acct": c["account"], "id": c["id"], "name": c["name"], "action": action}
        verb = "开启" if action == "on" else "关闭"
        kb = InlineKeyboardMarkup([[
            InlineKeyboardButton("✅ 确认%s" % verb, callback_data="v6_ok:" + tok),
            InlineKeyboardButton("❌ 取消", callback_data="v6_no"),
        ]])
        if action == "on":
            note = "开启会给网卡分配 IPv6 地址（如果 VCN/子网还没配 IPv6，会自动配好）。"
        else:
            note = "关闭会删除网卡上的 IPv6 地址。"
        await update.message.reply_text(
            "确认给 %s %s IPv6 吗？\n\n%s" % (c["name"], verb, note), reply_markup=kb)
        return
    msg = await update.message.reply_text("正在查 IPv6…")
    try:
        if context.args:
            query = " ".join(context.args)
            targets = await asyncio.to_thread(find_instances_sync, query)
            if not targets:
                await msg.edit_text("没找到匹配「%s」的实例。" % query)
                return
            if len(targets) > 1:
                await msg.edit_text("匹配到多个：\n" + "\n".join(
                    "%s（%s）[%s]" % (c["name"], c["ip"], c["account"]) for c in targets) + "\n请说得更具体一点。")
                return
        else:
            targets = await asyncio.to_thread(list_all_instances_sync)
        v6map = {}
        for acct in ACCOUNTS:
            ids = [c["id"] for c in targets if c["account"] == acct["alias"]]
            if not ids:
                continue
            v6map.update(await asyncio.to_thread(ipv6_for_instances_sync, acct, ids))
    except Exception as e:
        await msg.edit_text("查询失败：%s" % short_err(e))
        return
    if not targets:
        await msg.edit_text("账号下没有实例。")
        return
    lines = []
    any_missing = False
    for c in targets:
        v6 = v6map.get(c["id"], [])
        if v6:
            lines.append("• %s（%s）[%s]\n  IPv6：%s" % (c["name"], c["ip"], c["account"], "\n  IPv6：".join(v6)))
        else:
            any_missing = True
            lines.append("• %s（%s）[%s]\n  还没有 IPv6 地址" % (c["name"], c["ip"], c["account"]))
    text = "IPv6 地址：\n\n" + "\n\n".join(lines)
    if any_missing:
        text += ("\n\n没有 IPv6 的机子，用 /ipv6 <名字> on 就能直接开启，"
                 "VCN/子网没配 IPv6 的话也会自动配好。")
    await msg.edit_text(text)

async def on_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    if not await is_owner(update):
        await deny(update)
        return
    data = q.data or ""
    await q.answer()
    if data.startswith("create_ok:"):
        _, alias, cores, mem = data.split(":")
        acct = get_account(alias)
        cores, mem = int(cores), int(mem)
        await q.edit_message_text("正在 %s 创建 %d 核 / %dGB 的实例…" % (alias, cores, mem))
        try:
            inst, priv_path, ssh_user = await asyncio.to_thread(create_instance_sync, acct, cores, mem)
        except Exception as e:
            await q.edit_message_text("创建失败：%s" % short_err(e))
            return
        # Wait briefly for a public IP, then send the PEM private key.
        pub_ip = None
        for _ in range(12):
            await asyncio.sleep(5)
            try:
                _insts = await asyncio.to_thread(list_instances_sync, acct)
                for _c in _insts:
                    if _c["id"] == inst.id and _c["ip"] and _c["ip"] != "-":
                        pub_ip = _c["ip"]
                        break
            except Exception:
                pass
            if pub_ip:
                break
        await q.edit_message_text(
            """已提交创建：%s
状态：%s
公网 IP：%s

正在发送 SSH 私钥…""" % (inst.display_name, inst.lifecycle_state,
                            pub_ip or "分配中，稍后用 /instances 查看"))
        try:
            with open(priv_path, "rb") as _f:
                await q.message.reply_document(
                    document=_f,
                    filename="%s.pem" % inst.display_name,
                    caption="""这是新机子 %s 的 SSH 私钥（PEM），请妥善保存，不要发给别人。
登录命令：ssh -i %s.pem %s@%s
（IP 若还没分配，先用 /instances 查到 IP 再登录）""" % (
                        inst.display_name, inst.display_name, ssh_user,
                        pub_ip or "<公网IP>"))
        except Exception as _e:
            await q.message.reply_text(
                """创建成功，但发送私钥文件失败：%s
私钥已从服务器删除，请联系管理员。""" % short_err(_e))
        finally:
            try:
                os.remove(priv_path)
            except FileNotFoundError:
                pass
    elif data.startswith("create_pick:"):
        _, alias, cores_s, mem_s = data.split(":")
        acct = get_account(alias)
        cores = int(cores_s) if cores_s else None
        mem = int(mem_s) if mem_s else None
        if cores is None or mem is None:
            try:
                avail_cores, avail_mem = await _create_defaults(acct)
            except Exception as e:
                await q.edit_message_text("查实例失败：%s" % short_err(e))
                return
            cores = avail_cores
            mem = min(6 * cores, avail_mem) if cores else 0
        text, kb = await _create_confirm_view(acct, cores, mem)
        if kb is None:
            await q.edit_message_text(text)
        else:
            await q.edit_message_text(text, reply_markup=kb)
    elif data == "create_no":
        await q.edit_message_text("已取消创建。")
    elif data.startswith("delete_ok:"):
        token = data.split(":", 1)[1]
        d = PENDING_DELETES.pop(token, None)
        if not d:
            await q.edit_message_text("这个确认已经失效了（机器人重启过或超时），请重新发 /delete 再确认一次。")
            return
        acct = get_account(d["acct"])
        iid = d["id"]
        await q.edit_message_text("正在删除实例…")
        try:
            await asyncio.to_thread(terminate_sync, acct, iid)
        except Exception as e:
            await q.edit_message_text("删除失败：%s" % short_err(e))
            return
        await q.edit_message_text("已提交删除。")
    elif data == "delete_no":
        await q.edit_message_text("已取消删除。")
    elif data.startswith("cip_ok:"):
        tok = data.split(":", 1)[1]
        p = PENDING.get(tok)
        if not p:
            await q.edit_message_text("这个确认已经失效了（机器人重启过或超时），请重新发 /changeip 再确认一次。")
        else:
            await q.edit_message_text("⏳ 正在更换 %s 的公网 IP…" % p["name"])
            try:
                new_ip = await asyncio.to_thread(change_ip_sync, get_account(p["acct"]), p["id"])
            except Exception as e:
                await q.edit_message_text("更换 IP 失败：%s" % short_err(e))
            else:
                await q.edit_message_text(
                    "✅ 公网 IP 已更换\n\n%s\n旧 IP：%s\n新 IP：%s\n\n请用新 IP 重新建立 SSH 连接。" % (p["name"], p["ip"], new_ip))
    elif data == "cip_no":
        await q.edit_message_text("已取消更换。")
    elif data.startswith("reinst_img:"):
        parts = data.split(":")
        if len(parts) < 3:
            return
        tok, idx = parts[1], int(parts[2])
        p = PENDING.get(tok)
        if not p or idx >= len(p.get("images") or []):
            await q.edit_message_text("这个选择已经失效了，请重新发 /reinstall。")
        else:
            p["img_idx"] = idx
            img = p["images"][idx]
            kb = InlineKeyboardMarkup([[
                InlineKeyboardButton("🔥 确认立即重装", callback_data="reinst_ok:" + tok),
                InlineKeyboardButton("🔙 取消", callback_data="reinst_no"),
            ]])
            await q.edit_message_text(
                "⚠️【高危操作：系统重装最终确认】\n\n实例：%s\n镜像：%s\n\n系统盘将完全重置，执行后不可逆！重装后会生成一把新的 SSH 密钥发给你。\n确认要立即开始重装吗？" % (p["name"], img["display"]),
                reply_markup=kb)
    elif data.startswith("reinst_ok:"):
        tok = data.split(":", 1)[1]
        await _reinstall_execute(q, tok)
    elif data == "reinst_no":
        await q.edit_message_text("已取消重装。")
    elif data.startswith("spd_ok:"):
        tok = data.split(":", 1)[1]
        p = PENDING.get(tok)
        if not p:
            await q.edit_message_text("这个确认已经失效了，请重新发 /speed 再确认一次。")
        else:
            verb = "开启" if p["action"] == "on" else "关闭"
            wait_note = "创建 NAT 网关和负载均衡需要几分钟，请耐心等待。" if p["action"] == "on" else "正在删除负载均衡…"
            await q.edit_message_text("⏳ 正在给 %s %s 500Mbps…\n\n%s" % (p["name"], verb, wait_note))
            try:
                if p["action"] == "on":
                    res = await asyncio.to_thread(speed500_enable_sync, get_account(p["acct"]), p["id"])
                    await q.edit_message_text("✅ %s 的 500Mbps 已开启\n\n出口 IP：%s" % (p["name"], res))
                else:
                    res = await asyncio.to_thread(speed500_disable_sync, get_account(p["acct"]), p["id"])
                    await q.edit_message_text("✅ %s 的 500Mbps 已关闭\n\n当前公网 IP：%s" % (p["name"], res))
            except Exception as e:
                await q.edit_message_text("%s 500Mbps 失败：%s" % (verb, short_err(e)))
    elif data == "spd_no":
        await q.edit_message_text("已取消。")
    elif data.startswith("v6_ok:"):
        tok = data.split(":", 1)[1]
        p = PENDING.get(tok)
        if not p:
            await q.edit_message_text("这个确认已经失效了，请重新发 /ipv6 再确认一次。")
        else:
            verb = "开启" if p["action"] == "on" else "关闭"
            await q.edit_message_text("⏳ 正在给 %s %s IPv6…" % (p["name"], verb))
            try:
                if p["action"] == "on":
                    addr = await asyncio.to_thread(enable_ipv6_sync, get_account(p["acct"]), p["id"])
                    await q.edit_message_text("✅ %s 的 IPv6 已开启\n\nIPv6：%s" % (p["name"], addr))
                else:
                    n = await asyncio.to_thread(disable_ipv6_sync, get_account(p["acct"]), p["id"])
                    await q.edit_message_text("✅ %s 的 IPv6 已关闭（删除了 %d 个地址）。" % (p["name"], n))
            except Exception as e:
                await q.edit_message_text("%s IPv6 失败：%s" % (verb, short_err(e)))
    elif data == "v6_no":
        await q.edit_message_text("已取消。")
    elif data.startswith("rt_pick:"):
        alias = data.split(":", 1)[1]
        kb = InlineKeyboardMarkup([[
            InlineKeyboardButton("✅ 确认修复", callback_data="rt_ok:" + alias),
            InlineKeyboardButton("❌ 取消", callback_data="rt_no"),
        ]])
        await q.edit_message_text(
            "确认一键修复【%s】的路由表吗？\n\n会检查每个 VCN：没有互联网网关就新建一个，默认路由表补上 0.0.0.0/0 走网关，默认安全列表补上 0.0.0.0/0 全部放行。" % alias,
            reply_markup=kb)
    elif data.startswith("rt_ok:"):
        alias = data.split(":", 1)[1]
        acct = get_account(alias)
        await q.edit_message_text("⏳ 正在修复【%s】的路由表、网关与安全列表…" % alias)
        try:
            res = await asyncio.to_thread(routefix_sync, acct)
            await q.edit_message_text("✅ 【%s】路由表修复完成\n\n%s" % (alias, res))
        except Exception as e:
            await q.edit_message_text("修复失败：%s" % short_err(e))
    elif data == "rt_no":
        await q.edit_message_text("已取消。")
    elif data.startswith("op_pick:"):
        alias = data.split(":", 1)[1]
        kb = InlineKeyboardMarkup([[
            InlineKeyboardButton("✅ 确认放行", callback_data="op_ok:" + alias),
            InlineKeyboardButton("❌ 取消", callback_data="op_no"),
        ]])
        await q.edit_message_text(
            "确认开放【%s】的全部端口吗？\n\n⚠️ 会把该账号所有安全列表的出入站规则替换成 0.0.0.0/0 与 ::/0 全部放行，原来的自定义规则会被覆盖。" % alias,
            reply_markup=kb)
    elif data.startswith("op_ok:"):
        alias = data.split(":", 1)[1]
        acct = get_account(alias)
        await q.edit_message_text("⏳ 正在开放【%s】的全部端口…" % alias)
        try:
            n = await asyncio.to_thread(openports_sync, acct)
            await q.edit_message_text("✅ 【%s】已开放全部端口\n\n共更新 %d 个安全列表（出入站 0.0.0.0/0 与 ::/0 全部放行）。" % (alias, n))
        except Exception as e:
            await q.edit_message_text("放行失败：%s" % short_err(e))
    elif data == "op_no":
        await q.edit_message_text("已取消。")
    elif data.startswith("vol_sel:"):
        tok = data.split(":", 1)[1]
        text, kb = await _volume_detail_view(tok)
        if text is None:
            await q.edit_message_text("这个引导卷选择已经失效了，请重新发 /volumes。")
        else:
            await q.edit_message_text(text, reply_markup=kb)
    elif data == "vol_list":
        try:
            text, kb = await _volumes_list_view()
            await q.edit_message_text(text, reply_markup=kb)
        except Exception as e:
            await q.edit_message_text("查询失败：%s" % short_err(e))
    elif data.startswith("vol_detach:"):
        tok = data.split(":", 1)[1]
        p = PENDING.get(tok)
        if not p or not p.get("attachment_id"):
            await q.edit_message_text("这个引导卷选择已经失效了，请重新发 /volumes。")
        else:
            await q.edit_message_text("⏳ 正在分离引导卷 %s…" % p["name"])
            try:
                await asyncio.to_thread(detach_volume_sync, get_account(p["acct"]), p["attachment_id"])
                await q.edit_message_text("✅ 引导卷 %s 已分离。" % p["name"])
            except Exception as e:
                await q.edit_message_text("分离失败：%s\n\n如果机子还在运行，先用 /stop 关机再分离。" % short_err(e))
    elif data.startswith("vol_del:"):
        tok = data.split(":", 1)[1]
        p = PENDING.get(tok)
        if not p:
            await q.edit_message_text("这个引导卷选择已经失效了，请重新发 /volumes。")
        else:
            kb = InlineKeyboardMarkup([[
                InlineKeyboardButton("🗑️ 确认删除", callback_data="vol_del_ok:" + tok),
                InlineKeyboardButton("🔙 取消", callback_data="vol_sel:" + tok),
            ]])
            await q.edit_message_text(
                "确认删除引导卷吗？\n\n%s（%sGB）\n删了就没了，数据不保留。" % (p["name"], p["size"]),
                reply_markup=kb)
    elif data.startswith("vol_del_ok:"):
        tok = data.split(":", 1)[1]
        p = PENDING.get(tok)
        if not p:
            await q.edit_message_text("这个确认已经失效了，请重新发 /volumes。")
        else:
            await q.edit_message_text("⏳ 正在删除引导卷 %s…" % p["name"])
            try:
                await asyncio.to_thread(delete_volume_sync, get_account(p["acct"]), p["id"])
                await q.edit_message_text("✅ 引导卷 %s 已删除。" % p["name"])
            except Exception as e:
                await q.edit_message_text("删除失败：%s" % short_err(e))
    elif data.startswith("vol_exp:"):
        parts = data.split(":")
        if len(parts) < 3:
            return
        tok, size = parts[1], int(parts[2])
        p = PENDING.get(tok)
        if not p:
            await q.edit_message_text("这个引导卷选择已经失效了，请重新发 /volumes。")
        else:
            await q.edit_message_text("⏳ 正在把引导卷 %s 扩到 %dGB…" % (p["name"], size))
            try:
                await asyncio.to_thread(expand_volume_sync, get_account(p["acct"]), p["id"], size)
                await q.edit_message_text(
                    "✅ 引导卷 %s 已扩到 %dGB。\n\n注意：系统盘扩容后，系统里还要自己扩分区才能用上（Ubuntu 用 growpart + resize2fs）。" % (p["name"], size))
            except Exception as e:
                await q.edit_message_text("扩容失败：%s" % short_err(e))
    elif data == "vol_clean":
        kb = InlineKeyboardMarkup([[
            InlineKeyboardButton("🧹 确认清理", callback_data="vol_clean_ok"),
            InlineKeyboardButton("🔙 取消", callback_data="vol_list"),
        ]])
        await q.edit_message_text(
            "确认清理全部账号的闲置引导卷吗？\n\n会删除三个账号下所有未挂载且状态为 AVAILABLE 的引导卷，删了就没了。",
            reply_markup=kb)
    elif data == "vol_clean_ok":
        await q.edit_message_text("⏳ 正在清理各账号闲置引导卷…")
        try:
            total = 0
            parts = []
            for acct in ACCOUNTS:
                n = await asyncio.to_thread(clean_volumes_sync, acct)
                total += n
                parts.append("%s：%d 个" % (acct["alias"], n))
            await q.edit_message_text("✅ 清理完成，共删除 %d 个闲置引导卷。\n%s" % (total, "；".join(parts)))
        except Exception as e:
            await q.edit_message_text("清理失败：%s" % short_err(e))
    elif data.startswith("q_inj:"):
        alias = data.split(":", 1)[1]
        kb = InlineKeyboardMarkup([[
            InlineKeyboardButton("🛡️ 确认注入", callback_data="q_inj_ok:" + alias),
            InlineKeyboardButton("🔙 取消", callback_data="q_no"),
        ]])
        await q.edit_message_text(
            "确认给【%s】注入防扣费配额吗？\n\n会创建一条 Strict_Always_Free_Quota 策略：只允许免费层资源（A1 4核/24G、200GB 存储等），其他付费资源会被配额拦住。" % alias,
            reply_markup=kb)
    elif data.startswith("q_inj_ok:"):
        alias = data.split(":", 1)[1]
        acct = get_account(alias)
        await q.edit_message_text("⏳ 正在给【%s】注入防扣费配额…" % alias)
        try:
            await asyncio.to_thread(quota_inject_sync, acct)
            await q.edit_message_text("✅ 【%s】防扣费配额已注入。\n\n现在只允许免费层资源，其他付费资源会被配额拦住。" % alias)
        except Exception as e:
            await q.edit_message_text("注入失败：%s" % short_err(e))
    elif data.startswith("q_del:"):
        alias = data.split(":", 1)[1]
        kb = InlineKeyboardMarkup([[
            InlineKeyboardButton("🔓 确认解除", callback_data="q_del_ok:" + alias),
            InlineKeyboardButton("🔙 取消", callback_data="q_no"),
        ]])
        await q.edit_message_text(
            "确认解除【%s】的配额锁定吗？\n\n解除后，付费资源不再被配额拦住，有意外扣费的风险。" % alias,
            reply_markup=kb)
    elif data.startswith("q_del_ok:"):
        alias = data.split(":", 1)[1]
        acct = get_account(alias)
        await q.edit_message_text("⏳ 正在解除【%s】的配额锁定…" % alias)
        try:
            ok = await asyncio.to_thread(quota_delete_sync, acct)
            if ok:
                await q.edit_message_text("✅ 【%s】配额锁定已解除。" % alias)
            else:
                await q.edit_message_text("【%s】的配额策略本来就不存在，无需解除。" % alias)
        except Exception as e:
            await q.edit_message_text("解除失败：%s" % short_err(e))
    elif data == "q_no":
        await q.edit_message_text("已取消。")


async def _post_init(app):
    await app.bot.set_my_commands([
        BotCommand("start", "开机 / 显示帮助"),
        BotCommand("help", "显示帮助"),
        BotCommand("instances", "列出所有实例"),
        BotCommand("balance", "查试用金余额"),
        BotCommand("create", "建一台 A1 大机子"),
        BotCommand("delete", "删一台机子"),
        BotCommand("stop", "关机"),
        BotCommand("ipv6", "查机子的 IPv6 地址"),
        BotCommand("changeip", "换公网 IP"),
        BotCommand("reboot", "重启"),
        BotCommand("rename", "改名"),
        BotCommand("reinstall", "重装系统"),
        BotCommand("speed", "开启/关闭 500Mbps"),
        BotCommand("routefix", "修复路由表"),
        BotCommand("openports", "开放全部端口"),
        BotCommand("volumes", "管理引导卷"),
        BotCommand("traffic", "查当月出站流量"),
        BotCommand("quota", "防扣费配额"),
    ])


def main():
    app = Application.builder().token(CFG["telegram_token"]).post_init(_post_init).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("instances", cmd_instances))
    app.add_handler(CommandHandler("balance", cmd_balance))
    app.add_handler(CommandHandler("create", cmd_create))
    app.add_handler(CommandHandler("delete", cmd_delete))
    app.add_handler(CommandHandler("stop", cmd_stop))
    app.add_handler(CommandHandler("ipv6", cmd_ipv6))
    app.add_handler(CommandHandler("changeip", cmd_changeip))
    app.add_handler(CommandHandler("reboot", cmd_reboot))
    app.add_handler(CommandHandler("rename", cmd_rename))
    app.add_handler(CommandHandler("reinstall", cmd_reinstall))
    app.add_handler(CommandHandler("speed", cmd_speed))
    app.add_handler(CommandHandler("routefix", cmd_routefix))
    app.add_handler(CommandHandler("openports", cmd_openports))
    app.add_handler(CommandHandler("volumes", cmd_volumes))
    app.add_handler(CommandHandler("traffic", cmd_traffic))
    app.add_handler(CommandHandler("quota", cmd_quota))
    app.add_handler(CallbackQueryHandler(on_callback))
    log.info("OCI bot starting…")
    app.run_polling()


if __name__ == "__main__":
    main()
