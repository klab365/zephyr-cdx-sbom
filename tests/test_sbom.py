import json
from pathlib import Path
import yaml
from zephyr_sbom.collector import collect, _github_purl, _configured_modules, _component_for_root
from zephyr_sbom.exporter import write
from zephyr_sbom.validation import validate
from zephyr_sbom.sysbuild import discover_images
from zephyr_sbom.identity import assign_ref
from zephyr_sbom.vex import apply_decisions, component_revision, merge_vulnerabilities
from zephyr_sbom.models import Analysis, Component, Vulnerability
from zephyr_sbom.workspace import source_fingerprint
from zephyr_sbom.cli import main, vex_output_path
import subprocess


def fixture(tmp_path):
    b=tmp_path/"build"; (b/"app/zephyr").mkdir(parents=True); (b/"boot/zephyr").mkdir(parents=True)
    (b/"domains.yaml").write_text(yaml.safe_dump({"default":"app","build_dir":str(b),"domains":[{"name":"app","build_dir":"app"},{"name":"mcuboot","build_dir":"boot"}],"flash_order":["mcuboot","app"]}))
    for name in ("app","boot"):
        d=b/name
        (d/"zephyr/.config").write_text("CONFIG_FOO=y\n")
        (d/"zephyr/zephyr.map").write_text("libcrypto.a(foo.c.obj)\n")
        (d/"zephyr/zephyr.elf").write_bytes(b"fixture ELF")
    return b

def test_sysbuild_one_product_document(tmp_path):
    build=fixture(tmp_path)
    images, is_sysbuild=discover_images(build)
    assert is_sysbuild and {x[0] for x in images}=={"app","mcuboot"}
    assert images[0][0] == "app"  # Zephyr's declared default image is analyzed first.
    analysis=collect(build)
    assert len(analysis.images)==2
    out=build/"sbom.cdx.json"; write(analysis,out)
    assert validate(out)==[]
    doc=json.loads(out.read_text())
    assert doc["specVersion"]=="1.6" and len(doc["components"])==2
    assert doc["metadata"]["component"]["type"]=="firmware"
    assert all(image["type"]=="firmware" for image in doc["components"])
    assert "vulnerabilities" not in doc
    assert len({c["bom-ref"] for c in doc["components"]})==2

def test_regular_build(tmp_path):
    build=tmp_path/"build"; (build/"zephyr").mkdir(parents=True)
    (build/"zephyr/.config").write_text("CONFIG_TEST=y\n")
    (build/"zephyr/zephyr.elf").write_bytes(b"fixture ELF")
    analysis=collect(build)
    assert len(analysis.images)==1
    assert analysis.images[0].artifact_sha256

def test_firmware_version_and_logical_linked_components(tmp_path):
    app=tmp_path/"app"; app.mkdir()
    (app/"CMakeLists.txt").write_text("""cmake_minimum_required(VERSION 3.20)
project(sensor_node VERSION 2.3.4)
""")
    build=tmp_path/"build"; (build/"zephyr/include/generated/zephyr").mkdir(parents=True)
    (build/"zephyr/.config").write_text("CONFIG_TEST=y\n")
    (build/"CMakeCache.txt").write_text(f"""APPLICATION_SOURCE_DIR:PATH={app}
CMAKE_HOME_DIRECTORY:INTERNAL={app}
CMAKE_PROJECT_NAME:STATIC=sensor_node
BOARD:STRING=qemu_cortex_m3
""")
    (build/"zephyr/include/generated/zephyr/version.h").write_text('#define KERNEL_VERSION_STRING "3.7.0"\n')
    (build/"zephyr/zephyr_final.map").write_text("""app/libapp.a(main.c.obj)
zephyr/libzephyr.a(printk.c.obj)
zephyr/kernel/libkernel.a(thread.c.obj)
zephyr/modules/mbedtls/libmbedcrypto.a(mbedtls.c.obj)
/opt/sdk/lib/gcc/arm-zephyr-eabi/12.2.0/thumb/libgcc.a(foo.o)
/opt/sdk/picolibc/libc.a(memcpy.o)
""")
    analysis=collect(build)
    assert analysis.product_name=="sensor_node" and analysis.product_version=="2.3.4"
    image=analysis.images[0]
    assert image.name=="qemu_cortex_m3"
    assert {c.name for c in image.components}=={"Zephyr","Picolibc","GCC runtime","mbedtls"}
    assert next(c for c in image.components if c.name=="Zephyr").version=="3.7.0"

def test_fallback_map_is_not_claimed_as_final(tmp_path):
    build=tmp_path/"build"; (build/"zephyr").mkdir(parents=True)
    (build/"zephyr/.config").write_text("CONFIG_TEST=y\\n")
    (build/"zephyr/zephyr.map").write_text("libcrypto.a(foo.c.obj)\\n")
    image=collect(build).images[0]
    assert "non-final linker map zephyr.map inspected" in image.evidence
    assert image.components[0].confidence == "probable"
    assert "non-final linker map" in image.components[0].evidence[0]

def test_vex_output_path_tracks_custom_sbom_name():
    assert vex_output_path(Path("tmp/test.cdx.json")) == Path("tmp/test.vex.json")
    assert vex_output_path(Path("tmp/custom.json")) == Path("tmp/custom.vex.json")

def test_vex_is_written_separately_from_inventory_sbom(tmp_path):
    build=fixture(tmp_path)
    image=collect(build).images[0]; component=image.components[0]
    decisions=tmp_path/"decisions.yml"
    decisions.write_text(yaml.safe_dump({"decisions":[{
        "vulnerability":"CVE-2025-4444","component":component.name,
        "revision":component_revision(component),"image":image.name,
        "image_sha256":image.artifact_sha256,"state":"not_affected",
        "justification":"Vulnerable code is not present","evidence":["review-42"],
    }]}))
    assert main([str(build),"--vex-config",str(decisions)]) == 0
    sbom=json.loads((build/"sbom.cdx.json").read_text())
    vex=json.loads((build/"sbom.vex.json").read_text())
    assert "vulnerabilities" not in sbom
    assert vex["vulnerabilities"][0]["analysis"]["state"] == "not_affected"
    assert validate(build/"sbom.cdx.json") == []
    assert validate(build/"sbom.vex.json") == []

def test_missing_map_is_transparent(tmp_path):
    build=tmp_path/"build"; (build/"zephyr").mkdir(parents=True)
    (build/"zephyr/.config").write_text("CONFIG_TEST=y\n")
    analysis=collect(build)
    assert any("cannot be fully established" in x for x in analysis.diagnostics)

def test_image_scoped_vex_and_schema(tmp_path):
    analysis=collect(fixture(tmp_path)); image=analysis.images[0]; component=image.components[0]
    ref=assign_ref(component,image.name)
    decisions={"version":1,"decisions":[{"vulnerability":"CVE-2025-1234","component":component.name,"revision":component_revision(component),"image":image.name,"image_sha256":image.artifact_sha256,"state":"in_triage","justification":"Review pending","evidence":["SEC-1"]}]}
    path=tmp_path/"vex.yml"; path.write_text(yaml.safe_dump(decisions))
    apply_decisions(analysis,path)
    assert analysis.vulnerabilities[0].affected_ref==ref
    out=tmp_path/"vex.cdx.json"; write(analysis,out)
    assert validate(out)==[]

def test_vex_rejects_changed_image_hash(tmp_path):
    build=fixture(tmp_path)
    analysis=collect(build); image=analysis.images[0]; component=image.components[0]
    decision={"decisions":[{"vulnerability":"CVE-2025-1","component":component.name,"revision":component_revision(component),"image":image.name,"image_sha256":image.artifact_sha256,"state":"not_affected","justification":"reviewed","evidence":["SEC-1"]}]}
    path=tmp_path/"vex.yml"; path.write_text(yaml.safe_dump(decision))
    (build/"app/zephyr/zephyr.elf").write_bytes(b"changed firmware")
    changed=collect(build)
    apply_decisions(changed,path)
    assert not changed.vulnerabilities
    assert any("stale" in item for item in changed.diagnostics)

def test_stale_vex_is_ignored(tmp_path):
    analysis=collect(fixture(tmp_path)); image=analysis.images[0]; component=image.components[0]
    path=tmp_path/"vex.yml"
    path.write_text(yaml.safe_dump({"decisions":[{"vulnerability":"CVE-2025-1","component":component.name,"revision":"wrong","image":image.name,"image_sha256":image.artifact_sha256,"state":"not_affected","justification":"reason","evidence":["ticket"]}]}))
    apply_decisions(analysis,path)
    assert not analysis.vulnerabilities
    assert any("stale" in x for x in analysis.diagnostics)

def test_kconfig_module_presence_is_not_usage_evidence(tmp_path):
    cmsis=tmp_path/"cmsis"; cmsis.mkdir()
    config=f'''# cmsis ({cmsis})
CONFIG_ZEPHYR_CMSIS_MODULE=y
CONFIG_HAS_CMSIS_CORE=y
# end of cmsis ({cmsis})
# zcbor ({tmp_path}/zcbor)
CONFIG_ZEPHYR_ZCBOR_MODULE=y
# CONFIG_ZCBOR is not set
# end of zcbor ({tmp_path}/zcbor)
# zephyr-sbom ({tmp_path}/zephyr-sbom)
CONFIG_ZEPHYR_SBOM=y
CONFIG_ZEPHYR_ZEPHYR_SBOM_MODULE=y
# end of zephyr-sbom ({tmp_path}/zephyr-sbom)
'''
    modules=_configured_modules(config)
    assert len(modules)==1 and modules[0][0]=="cmsis"
    assert modules[0][2]==["CONFIG_HAS_CMSIS_CORE"]

def test_github_purl_only_for_known_github_origin():
    assert _github_purl("https://github.com/zephyrproject-rtos/zephyr.git") == "pkg:github/zephyrproject-rtos/zephyr"
    assert _github_purl("https://example.org/vendor/lib.git") is None

def test_duplicate_manual_vex_decisions_are_merged(tmp_path):
    ref="component-ref"
    analysis=Analysis(images=[],vulnerabilities=[
        Vulnerability("CVE-2025-1234",affected_ref=ref,state="not_affected",detail="reviewed",source="manual"),
        Vulnerability("CVE-2025-1234",affected_ref=ref,state="not_affected",detail="reviewed again",source="manual"),
    ])
    merge_vulnerabilities(analysis)
    assert len(analysis.vulnerabilities)==1
    assert analysis.vulnerabilities[0].state=="not_affected"

def test_dirty_source_revision_changes_with_local_patch(tmp_path):
    repo=tmp_path/"module"; repo.mkdir()
    subprocess.run(["git","init","-q",str(repo)],check=True)
    subprocess.run(["git","-C",str(repo),"config","user.email","test@example.com"],check=True)
    subprocess.run(["git","-C",str(repo),"config","user.name","Test"],check=True)
    source=repo/"source.c"; source.write_text("int value = 1;\\n")
    subprocess.run(["git","-C",str(repo),"add","source.c"],check=True)
    subprocess.run(["git","-C",str(repo),"commit","-qm","initial"],check=True)
    clean=_component_for_root(repo,"example",["test evidence"])
    source.write_text("int value = 2;\\n")
    dirty=_component_for_root(repo,"example",["test evidence"])
    assert clean.source_revision != dirty.source_revision
    assert clean.source_fingerprint is None and dirty.source_fingerprint == source_fingerprint(repo)

def test_image_bom_ref_does_not_depend_on_build_path(tmp_path):
    first=collect(fixture(tmp_path/"one")); second=collect(fixture(tmp_path/"two"))
    first_doc=json.loads(json.dumps(__import__("zephyr_sbom.exporter",fromlist=["document"]).document(first)))
    second_doc=__import__("zephyr_sbom.exporter",fromlist=["document"]).document(second)
    assert [c["bom-ref"] for c in first_doc["components"]] == [c["bom-ref"] for c in second_doc["components"]]
    assert all("properties" not in image for image in first_doc["components"])
    assert all("properties" not in component for image in first_doc["components"] for component in image["components"])
    assert "properties" not in first_doc["metadata"]["component"]
