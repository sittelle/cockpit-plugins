#!/usr/bin/env python3
import sys
import os
import posixpath
import json
import re
import subprocess
from typing import Dict, Any, List, Optional

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.dirname(SCRIPT_DIR)
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
if PARENT_DIR not in sys.path:
    sys.path.insert(0, PARENT_DIR)

from enums import (
    VDevType,
    AshiftType,
    ScrubAction,
    TrimAction,
    CompressionType,
    DatasetType,
)
from command_builder import CommandBuilder, VDevConfig
from parsers import (
    parse_zpool_list,
    parse_zpool_status,
    parse_zpool_properties,
    parse_zfs_list,
    parse_zfs_snapshots,
    parse_lsblk,
    parse_smartctl,
    parse_arcstats,
    parse_int,
)
from sanoid_manager import (
    parse_sanoid_conf_file,
    update_sanoid_policy,
    remove_sanoid_policy,
)

SANOID_CONF_PATH = "/etc/sanoid/sanoid.conf"
FILE_SHARING_HELPER = "/usr/libexec/cockpit-file-sharing/file_sharing_helper.py"
SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9_\-\.\:\/\@\#\%\=\+]+$")


def _atomic_write(target_path: str, content: str) -> None:
    """Writes file atomically using a temporary file and replace."""
    os.makedirs(os.path.dirname(target_path), exist_ok=True)
    tmp_path = f"{target_path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(content)
    os.replace(tmp_path, target_path)



def validate_name(name: str, field_name: str = "Name") -> str:
    if not name or not SAFE_NAME_RE.match(name):
        raise ValueError(f"Invalid {field_name}: '{name}' contains forbidden characters")
    return name


def validate_device_path(path: str, field_name: str = "device") -> str:
    """Validates a vdev/device argument destined for zpool/zfs commands.

    ZFS happily accepts any regular file as a file-backed vdev, so without
    this check a caller could point zpool/zfs at an arbitrary path (e.g.
    '/etc/cron.d/x') and have it overwritten with vdev labels as root.
    Restricting to paths under /dev/ keeps these commands to real block
    devices, matching what the UI is actually meant to expose.
    """
    validate_name(path, field_name)
    if ".." in path.split("/"):
        raise ValueError(f"Invalid {field_name}: '{path}' must not contain '..'")
    if posixpath.normpath(path) != path or not path.startswith("/dev/"):
        raise ValueError(f"Invalid {field_name}: '{path}' must be a device path under /dev/")
    return path


def run_cmd(args: List[str], check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=check,
    )


class ZfsService:

    def __init__(self):
        self.builder = CommandBuilder()

    def get_sanoid_info(self) -> Dict[str, Any]:
        sanoid_bin = run_cmd(["which", "sanoid"]).returncode == 0
        conf_exists = os.path.exists(SANOID_CONF_PATH)

        if not sanoid_bin and not conf_exists:
            return {
                "installed": False,
                "sanoid_installed": False,
                "policies": [],
                "templates": {},
            }

        policies = []
        templates = {}
        if conf_exists:
            try:
                with open(SANOID_CONF_PATH, "r", encoding="utf-8") as f:
                    parsed = parse_sanoid_conf_file(f.read())
                    policies = parsed.get("policies", [])
                    templates = parsed.get("templates", {})
            except Exception:
                pass

        sanoid_timer = run_cmd(["systemctl", "is-active", "sanoid.timer"]).stdout.strip() == "active"
        sanoid_svc = run_cmd(["systemctl", "is-active", "sanoid.service"]).stdout.strip() == "active"

        return {
            "installed": True,
            "sanoid_installed": sanoid_bin or conf_exists,
            "sanoid_timer_active": sanoid_timer,
            "sanoid_service_active": sanoid_svc,
            "templates": templates,
            "policies": policies,
        }

    def sanoid_save_schedule(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        dataset = payload.get("dataset", "").strip()
        if not dataset:
            raise ValueError("Dataset path is required to save Sanoid schedule")
        validate_name(dataset, "dataset")

        content = ""
        if os.path.exists(SANOID_CONF_PATH):
            with open(SANOID_CONF_PATH, "r", encoding="utf-8") as f:
                content = f.read()

        updated_content = update_sanoid_policy(content, payload)
        _atomic_write(SANOID_CONF_PATH, updated_content)

        return {
            "success": True,
            "message": f"Sanoid schedule for '{dataset}' saved successfully",
        }

    def sanoid_delete_schedule(self, dataset: str) -> Dict[str, Any]:
        clean_ds = dataset.strip()
        if not clean_ds:
            raise ValueError("Dataset path is required to delete Sanoid schedule")
        validate_name(clean_ds, "dataset")

        if not os.path.exists(SANOID_CONF_PATH):
            return {"success": True, "message": "No configuration file found"}

        with open(SANOID_CONF_PATH, "r", encoding="utf-8") as f:
            content = f.read()

        updated_content = remove_sanoid_policy(content, clean_ds)
        _atomic_write(SANOID_CONF_PATH, updated_content)

        return {
            "success": True,
            "message": f"Sanoid schedule for '{clean_ds}' deleted successfully",
        }



    def get_system_info(self) -> Dict[str, Any]:
        kmod_loaded = os.path.exists("/proc/spl/kstat/zfs") or os.path.exists("/sys/module/zfs")
        zfs_ver = ""
        try:
            p = run_cmd(["zfs", "version"])
            if p.returncode == 0:
                zfs_ver = p.stdout.strip()
        except Exception:
            pass

        arc_stats = {}
        arcstats_file = "/proc/spl/kstat/zfs/arcstats"
        if os.path.exists(arcstats_file):
            try:
                with open(arcstats_file, "r") as f:
                    arc_stats = parse_arcstats(f.read())
            except Exception:
                pass

        sanoid_info = self.get_sanoid_info()

        return {
            "kernel_module_loaded": kmod_loaded,
            "version": zfs_ver,
            "arc": arc_stats,
            "sanoid": sanoid_info,
        }


    def get_pools(self) -> List[Dict[str, Any]]:
        p_list = run_cmd(["zpool", "list", "-p", "-H", "-o", "name,size,alloc,free,frag,cap,dedup,health,altroot,guid"])
        if p_list.returncode != 0:
            return []

        pools = parse_zpool_list(p_list.stdout)
        for pool in pools:
            name = pool["name"]
            p_status = run_cmd(["zpool", "status", "-p", "-P", name])
            if p_status.returncode == 0:
                status_data = parse_zpool_status(p_status.stdout)
                pool["scan"] = status_data.get("scan", {})
                pool["vdevs"] = status_data.get("vdevs", [])
                pool["cache"] = status_data.get("cache", [])
                pool["logs"] = status_data.get("logs", [])
                pool["spares"] = status_data.get("spares", [])
                pool["special"] = status_data.get("special", [])
                pool["dedup_vdevs"] = status_data.get("dedup", [])

        return pools

    def get_pool_status(self, pool_name: str) -> Dict[str, Any]:
        validate_name(pool_name, "pool_name")
        p = run_cmd(["zpool", "status", "-p", "-P", pool_name])
        if p.returncode != 0:
            return {"error": p.stderr.strip()}
        return parse_zpool_status(p.stdout)

    def get_pool_properties(self, pool_name: str) -> Dict[str, str]:
        validate_name(pool_name, "pool_name")
        p = run_cmd(["zpool", "get", "all", "-p", "-H", pool_name])
        if p.returncode != 0:
            return {}
        return parse_zpool_properties(p.stdout)

    def get_datasets(self, pool_name: Optional[str] = None) -> List[Dict[str, Any]]:
        cmd = [
            "zfs", "list", "-p", "-H", "-t", "filesystem,volume",
            "-o", "name,type,used,avail,refer,mountpoint,mounted,compression,compressratio,dedup,encryption,keystatus,atime,sync,quota,reservation,recordsize,volsize,volblocksize,origin"
        ]
        if pool_name:
            validate_name(pool_name, "pool_name")
            cmd.append(pool_name)

        p = run_cmd(cmd)
        if p.returncode != 0:
            return []

        datasets = parse_zfs_list(p.stdout)
        
        snap_cmd = ["zfs", "list", "-p", "-H", "-t", "snapshot", "-o", "name"]
        if pool_name:
            snap_cmd.append(pool_name)
        p_snaps = run_cmd(snap_cmd)
        snap_counts: Dict[str, int] = {}
        if p_snaps.returncode == 0:
            for line in p_snaps.stdout.strip().splitlines():
                if "@" in line:
                    ds = line.split("@", 1)[0]
                    snap_counts[ds] = snap_counts.get(ds, 0) + 1

        for d in datasets:
            d["snapshot_count"] = snap_counts.get(d["name"], 0)

        return datasets

    def get_snapshots(self, path: Optional[str] = None) -> List[Dict[str, Any]]:
        cmd = ["zfs", "list", "-p", "-H", "-t", "snapshot", "-o", "name,creation,used,refer,clones"]
        if path:
            validate_name(path, "path")
            cmd.append(path)

        p = run_cmd(cmd)
        if p.returncode != 0:
            return []

        return parse_zfs_snapshots(p.stdout)

    def get_disks(self) -> List[Dict[str, Any]]:
        p = run_cmd(["lsblk", "-a", "-J", "-b", "-o", "NAME,KNAME,PATH,SIZE,ROTA,TYPE,TRAN,SERIAL,WWN,MODEL,MOUNTPOINT,FSTYPE,UUID,HOTPLUG"])
        if p.returncode != 0:
            return []

        raw_devices = parse_lsblk(p.stdout)
        disks = []
        pools = self.get_pools()
        pool_device_map: Dict[str, str] = {}
        for pool in pools:
            pool_name = pool["name"]

            def map_vdevs(vdev_list):
                for v in vdev_list:
                    dev_name = v.get("name", "")
                    if dev_name:
                        pool_device_map[dev_name] = pool_name
                        base_dev = os.path.basename(dev_name)
                        pool_device_map[base_dev] = pool_name
                        candidates = [
                            dev_name,
                            f"/dev/{dev_name}",
                            f"/dev/disk/by-id/{dev_name}",
                            f"/dev/disk/by-path/{dev_name}",
                        ]
                        for c in candidates:
                            try:
                                if os.path.exists(c):
                                    real = os.path.realpath(c)
                                    pool_device_map[real] = pool_name
                                    pool_device_map[os.path.basename(real)] = pool_name
                            except Exception:
                                pass
                    if v.get("children"):
                        map_vdevs(v["children"])

            map_vdevs(pool.get("vdevs", []))
            map_vdevs(pool.get("cache", []))
            map_vdevs(pool.get("logs", []))
            map_vdevs(pool.get("spares", []))
            map_vdevs(pool.get("special", []))
            map_vdevs(pool.get("dedup_vdevs", []))

        def get_system_mount(device_info: Dict[str, Any]) -> Optional[str]:
            mountpoint = device_info.get("mountpoint")
            if mountpoint and (mountpoint in ("/", "/boot", "/boot/efi", "/usr", "/var", "/home", "/etc") or mountpoint.startswith("/snap") or mountpoint == "[SWAP]"):
                return mountpoint
            for child in device_info.get("children", []):
                child_mount = get_system_mount(child)
                if child_mount:
                    return child_mount
            return None

        for dev in raw_devices:
            dev_name = dev.get("name", "")
            dev_type = dev.get("type", "")
            if dev_type in ("disk", "loop") and not dev_name.startswith("zd") and not dev_name.startswith("ram"):
                if parse_int(dev.get("size", 0)) <= 0:
                    continue
                path = dev.get("path") or f"/dev/{dev.get('name')}"

                smart_info = {"health": "UNKNOWN", "temperature": None}
                if not dev_name.startswith("loop"):
                    try:
                        p_smart = run_cmd(["smartctl", "-j", "-H", "-A", "-i", path])
                        if p_smart.returncode in (0, 4):
                            smart_info = parse_smartctl(p_smart.stdout)
                    except Exception:
                        pass

                pool_name = pool_device_map.get(path) or pool_device_map.get(dev.get("name"))
                if not pool_name and dev.get("children"):
                    matched_pools = []
                    for child in dev["children"]:
                        child_path = child.get("path") or f"/dev/{child.get('name')}"
                        child_name = child.get("name", "")
                        matched_pool = pool_device_map.get(child_path) or pool_device_map.get(child_name)
                        if matched_pool:
                            entry = f"{matched_pool} ({child_name})"
                            if entry not in matched_pools:
                                matched_pools.append(entry)
                    if matched_pools:
                        pool_name = ", ".join(matched_pools)



                disks.append({
                    "name": dev.get("name"),
                    "path": path,
                    "size": dev.get("size", 0),
                    "model": dev.get("model") or smart_info.get("model") or "",
                    "serial": dev.get("serial") or smart_info.get("serial") or "",
                    "wwn": dev.get("wwn") or "",
                    "transport": dev.get("tran") or "",
                    "rotational": dev.get("rota", True),
                    "smart_health": smart_info.get("health", "UNKNOWN"),
                    "temperature": smart_info.get("temperature"),
                    "pool": pool_name,
                    "system_mount": get_system_mount(dev),
                    "partitions": dev.get("children", []),
                })

        return disks

    def _exec(self, cmd: List[str]) -> Dict[str, Any]:
        p = run_cmd(cmd)
        return {
            "success": p.returncode == 0,
            "returncode": p.returncode,
            "stdout": p.stdout.strip(),
            "stderr": p.stderr.strip(),
            "command": " ".join(cmd),
        }

    def pool_create(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        name = validate_name(payload["name"], "pool_name")
        vdevs = []
        for v in payload.get("vdevs", []):
            raw_type = v.get("type", "data")
            v_type = VDevType(raw_type) if raw_type in [e.value for e in VDevType] else VDevType.DATA
            devices = [validate_device_path(d, "device") for d in v.get("devices", [])]
            draid_data = int(v["draid_data"]) if v.get("draid_data") is not None else None
            draid_spares = int(v["draid_spares"]) if v.get("draid_spares") is not None else None
            is_mirror = bool(v.get("is_mirror", False) or v.get("layout") == "mirror")
            vdevs.append(
                VDevConfig(
                    type=v_type,
                    devices=devices,
                    draid_data=draid_data,
                    draid_spares=draid_spares,
                    is_mirror=is_mirror,
                )
            )
        
        ashift_val = payload.get("ashift")
        ashift = AshiftType(int(ashift_val)) if ashift_val else AshiftType.ASHIFT_AUTO
        
        comp_val = payload.get("compression")
        compression = CompressionType(comp_val) if comp_val else CompressionType.OFF

        cmd = self.builder.build_pool_create(
            name=name,
            vdevs=vdevs,
            ashift=ashift,
            compression=compression,
            altroot=payload.get("altroot"),
            mountpoint=payload.get("mountpoint"),
            properties=payload.get("properties"),
            force=payload.get("force", False),
        )
        return self._exec(cmd)

    def pool_destroy(self, pool_name: str, force: bool = True) -> Dict[str, Any]:
        name = validate_name(pool_name, "pool_name")
        cmd = self.builder.build_pool_destroy(name, force=force)
        return self._exec(cmd)

    def pool_export(self, pool_name: str, force: bool = False) -> Dict[str, Any]:
        name = validate_name(pool_name, "pool_name")
        cmd = self.builder.build_pool_export(name, force=force)
        return self._exec(cmd)

    def pool_import(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        name = payload.get("name")
        if name:
            validate_name(name, "pool_name")
        cmd = self.builder.build_pool_import(
            name=name,
            force=payload.get("force", True),
            altroot=payload.get("altroot"),
            directory=payload.get("directory", "/dev/disk/by-id"),
            import_all=payload.get("import_all", not bool(name)),
        )
        return self._exec(cmd)

    def pool_scrub(self, pool_name: str, action: str = "start") -> Dict[str, Any]:
        name = validate_name(pool_name, "pool_name")
        scrub_action = ScrubAction(action)
        cmd = self.builder.build_pool_scrub(name, action=scrub_action)
        return self._exec(cmd)

    def pool_trim(self, pool_name: str, action: str = "start", device: Optional[str] = None) -> Dict[str, Any]:
        name = validate_name(pool_name, "pool_name")
        trim_action = TrimAction(action)
        dev = validate_name(device, "device") if device else None
        cmd = self.builder.build_pool_trim(name, action=trim_action, device=dev)
        return self._exec(cmd)

    def pool_clear(self, pool_name: str, device: Optional[str] = None) -> Dict[str, Any]:
        name = validate_name(pool_name, "pool_name")
        dev = validate_name(device, "device") if device else None
        cmd = self.builder.build_pool_clear(name, device=dev)
        return self._exec(cmd)

    def pool_set_property(self, pool_name: str, prop: str, value: str) -> Dict[str, Any]:
        name = validate_name(pool_name, "pool_name")
        validate_name(prop, "prop")
        cmd = self.builder.build_pool_set_property(name, prop=prop, value=value)
        return self._exec(cmd)

    def dataset_create(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        path = validate_name(payload["path"], "dataset_path")
        ds_type = payload.get("type", "filesystem")
        properties = payload.get("properties")

        if ds_type == "volume":
            size = payload.get("size", "10G")
            volblocksize = payload.get("volblocksize")
            sparse = payload.get("sparse", True)
            cmd = self.builder.build_dataset_create_zvol(
                path=path,
                size=size,
                volblocksize=volblocksize,
                sparse=sparse,
                properties=properties,
            )
        else:
            cmd = self.builder.build_dataset_create(
                path=path,
                type=DatasetType.FILESYSTEM,
                properties=properties,
            )
        return self._exec(cmd)

    def dataset_destroy(self, path: str, recursive: bool = True, force: bool = True) -> Dict[str, Any]:
        ds_path = validate_name(path, "dataset_path")
        cmd = self.builder.build_dataset_destroy(ds_path, recursive=recursive, force=force)
        return self._exec(cmd)

    def dataset_rename(self, old_path: str, new_path: str) -> Dict[str, Any]:
        old_p = validate_name(old_path, "old_path")
        new_p = validate_name(new_path, "new_path")
        cmd = self.builder.build_dataset_rename(old_p, new_p)
        return self._exec(cmd)

    def dataset_mount(self, path: str) -> Dict[str, Any]:
        ds_path = validate_name(path, "dataset_path")
        cmd = self.builder.build_dataset_mount(ds_path)
        return self._exec(cmd)

    def dataset_unmount(self, path: str, force: bool = False) -> Dict[str, Any]:
        ds_path = validate_name(path, "dataset_path")
        cmd = self.builder.build_dataset_unmount(ds_path, force=force)
        return self._exec(cmd)

    def dataset_set_property(self, path: str, prop: str, value: str) -> Dict[str, Any]:
        ds_path = validate_name(path, "dataset_path")
        validate_name(prop, "prop")
        cmd = self.builder.build_dataset_set_property(ds_path, prop=prop, value=value)
        return self._exec(cmd)

    def dataset_inherit_property(self, path: str, prop: str) -> Dict[str, Any]:
        ds_path = validate_name(path, "dataset_path")
        validate_name(prop, "prop")
        cmd = self.builder.build_dataset_inherit(ds_path, prop=prop)
        return self._exec(cmd)

    # Configure SMB and NFS shares via cockpit-file-sharing helper.
    def share_dataset(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        path = payload.get("path")
        if not path:
            return {"status": "error", "message": "Dataset path is required"}

        known_mountpoints = {
            ds.get("mountpoint") for ds in self.get_datasets() if ds.get("mountpoint")
        }
        if path not in known_mountpoints:
            return {
                "status": "error",
                "message": f"'{path}' is not a known ZFS dataset mountpoint",
            }

        helper = FILE_SHARING_HELPER
        if not os.path.exists(helper):
            return {"status": "error", "message": "File sharing helper is not installed"}

        smb = bool(payload.get("smb", False))
        nfs = bool(payload.get("nfs", False))

        if smb:
            share_name = path.split("/")[-1] or "share"
            smb_data = json.dumps({
                "name": share_name,
                "path": path,
                "comment": f"ZFS share {path}",
                "read_only": False,
                "browseable": True,
                "guest_ok": False,
            })
            run_cmd([sys.executable or "python3", helper, "save_smb_share", "--data", smb_data])

        if nfs:
            nfs_data = json.dumps({
                "path": path,
                "clients": [{"host": "*", "read_only": False, "sync": True, "root_squash": True, "no_subtree_check": True}],
            })
            run_cmd([sys.executable or "python3", helper, "save_nfs_export", "--data", nfs_data])

        return {"status": "success", "message": "Dataset shared"}

    def snapshot_create(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        path = validate_name(payload["path"], "dataset_path")
        snap_name = validate_name(payload["name"], "snapshot_name")
        recursive = payload.get("recursive", False)
        cmd = self.builder.build_snapshot_create(path, snapshot_name=snap_name, recursive=recursive)
        return self._exec(cmd)

    def snapshot_destroy(self, snapshot_path: str, recursive: bool = False) -> Dict[str, Any]:
        snap_p = validate_name(snapshot_path, "snapshot_path")
        cmd = self.builder.build_snapshot_destroy(snap_p, recursive=recursive)
        return self._exec(cmd)

    def snapshot_rollback(self, snapshot_path: str, destroy_intermediate: bool = True) -> Dict[str, Any]:
        snap_p = validate_name(snapshot_path, "snapshot_path")
        cmd = self.builder.build_snapshot_rollback(snap_p, destroy_intermediate=destroy_intermediate)
        return self._exec(cmd)

    def snapshot_clone(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        snapshot_path = validate_name(payload["snapshot"], "snapshot_path")
        clone_path = validate_name(payload["clone_path"], "clone_path")
        properties = payload.get("properties")
        cmd = self.builder.build_snapshot_clone(snapshot_path, clone_path=clone_path, properties=properties)
        return self._exec(cmd)

    def disk_action(
        self,
        action: str,
        pool: str,
        device: str,
        new_device: Optional[str] = None,
        force: bool = False,
    ) -> Dict[str, Any]:
        pool_name = validate_name(pool, "pool_name")
        dev = validate_device_path(device, "device")
        new_dev = validate_device_path(new_device, "new_device") if new_device else None

        if action == "offline":
            cmd = self.builder.build_pool_offline(pool_name, dev)
        elif action == "online":
            cmd = self.builder.build_pool_online(pool_name, dev)
        elif action == "detach":
            cmd = self.builder.build_pool_detach(pool_name, dev)
        elif action == "attach" and new_dev:
            cmd = self.builder.build_pool_attach(pool_name, dev, new_dev, force=force)
        elif action == "replace" and new_dev:
            cmd = self.builder.build_pool_replace(pool_name, dev, new_dev, force=force)
        else:
            raise ValueError(f"Unknown or invalid disk action: '{action}'")

        return self._exec(cmd)


def main():
    if len(sys.argv) < 2:
        print(json.dumps({"error": "No action specified"}))
        sys.exit(1)

    action = sys.argv[1]
    svc = ZfsService()

    try:
        if action == "system-info":
            res = svc.get_system_info()
        elif action == "pools-list":
            res = svc.get_pools()
        elif action == "pool-status":
            pool = sys.argv[2] if len(sys.argv) > 2 else ""
            res = svc.get_pool_status(pool)
        elif action == "pool-properties":
            pool = sys.argv[2] if len(sys.argv) > 2 else ""
            res = svc.get_pool_properties(pool)
        elif action == "pool-create":
            payload = json.loads(sys.argv[2])
            res = svc.pool_create(payload)
        elif action == "pool-destroy":
            pool = sys.argv[2]
            res = svc.pool_destroy(pool)
        elif action == "pool-export":
            pool = sys.argv[2]
            res = svc.pool_export(pool)
        elif action == "pool-import":
            payload = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
            res = svc.pool_import(payload)
        elif action == "pool-scrub":
            pool = sys.argv[2]
            scrub_action = sys.argv[3] if len(sys.argv) > 3 else "start"
            res = svc.pool_scrub(pool, scrub_action)
        elif action == "pool-trim":
            pool = sys.argv[2]
            trim_action = sys.argv[3] if len(sys.argv) > 3 else "start"
            device = sys.argv[4] if len(sys.argv) > 4 else None
            res = svc.pool_trim(pool, trim_action, device)
        elif action == "pool-clear":
            pool = sys.argv[2]
            device = sys.argv[3] if len(sys.argv) > 3 else None
            res = svc.pool_clear(pool, device)
        elif action == "pool-set-property":
            pool, prop, val = sys.argv[2], sys.argv[3], sys.argv[4]
            res = svc.pool_set_property(pool, prop, val)
        elif action == "datasets-list":
            pool = sys.argv[2] if len(sys.argv) > 2 else None
            res = svc.get_datasets(pool)
        elif action == "dataset-create":
            payload = json.loads(sys.argv[2])
            res = svc.dataset_create(payload)
        elif action == "dataset-destroy":
            path = sys.argv[2]
            recursive = sys.argv[3].lower() == "true" if len(sys.argv) > 3 else True
            res = svc.dataset_destroy(path, recursive=recursive)
        elif action == "dataset-rename":
            old_p, new_p = sys.argv[2], sys.argv[3]
            res = svc.dataset_rename(old_p, new_p)
        elif action == "dataset-mount":
            path = sys.argv[2]
            res = svc.dataset_mount(path)
        elif action == "dataset-unmount":
            path = sys.argv[2]
            force = sys.argv[3].lower() == "true" if len(sys.argv) > 3 else False
            res = svc.dataset_unmount(path, force=force)
        elif action == "dataset-set-property":
            path, prop, val = sys.argv[2], sys.argv[3], sys.argv[4]
            res = svc.dataset_set_property(path, prop, val)
        elif action == "dataset-inherit-property":
            path, prop = sys.argv[2], sys.argv[3]
            res = svc.dataset_inherit_property(path, prop)
        elif action == "dataset-share":
            payload = json.loads(sys.argv[2])
            res = svc.share_dataset(payload)
        elif action == "snapshots-list":
            path = sys.argv[2] if len(sys.argv) > 2 else None
            res = svc.get_snapshots(path)
        elif action == "snapshot-create":
            payload = json.loads(sys.argv[2])
            res = svc.snapshot_create(payload)
        elif action == "snapshot-destroy":
            snap_path = sys.argv[2]
            recursive = sys.argv[3].lower() == "true" if len(sys.argv) > 3 else False
            res = svc.snapshot_destroy(snap_path, recursive=recursive)
        elif action == "snapshot-rollback":
            snap_path = sys.argv[2]
            destroy_inter = sys.argv[3].lower() == "true" if len(sys.argv) > 3 else True
            res = svc.snapshot_rollback(snap_path, destroy_intermediate=destroy_inter)
        elif action == "snapshot-clone":
            payload = json.loads(sys.argv[2])
            res = svc.snapshot_clone(payload)
        elif action == "disks-list":
            res = svc.get_disks()
        elif action == "disk-action":
            act = sys.argv[2]
            pool = sys.argv[3]
            device = sys.argv[4]
            new_device = sys.argv[5] if len(sys.argv) > 5 and sys.argv[5] else None
            force = sys.argv[6].lower() == "true" if len(sys.argv) > 6 else False
            res = svc.disk_action(act, pool, device, new_device, force=force)
        elif action == "probe-sharing-services":
            smb_rc = subprocess.run(["systemctl", "is-active", "smbd"], capture_output=True).returncode
            nfs_rc = subprocess.run(["systemctl", "is-active", "nfs-server"], capture_output=True).returncode
            if nfs_rc != 0:
                nfs_rc = subprocess.run(["systemctl", "is-active", "nfs-kernel-server"], capture_output=True).returncode
            res = {
                "smb": smb_rc == 0,
                "nfs": nfs_rc == 0,
            }
        elif action == "sanoid-info":
            res = svc.get_sanoid_info()
        elif action == "sanoid-save-schedule":
            payload = json.loads(sys.argv[2])
            res = svc.sanoid_save_schedule(payload)
        elif action == "sanoid-delete-schedule":
            dataset = sys.argv[2]
            res = svc.sanoid_delete_schedule(dataset)
        else:
            res = {"error": f"Unknown action '{action}'"}

        print(json.dumps(res, indent=2))
    except Exception as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
