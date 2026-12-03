#![cfg(feature = "lua")]

use celer_scenarios::lua_script::vm::LuaWorkerVm;

#[test]
fn lua_worker_vm_executes_wrk_compatible_hooks() {
    let script = r#"
        local wid = -1
        local count = 0
        function setup(worker_id)
            wid = worker_id
        end
        function request()
            count = count + 1
            return {
                method = "POST",
                path = "/items/" .. tostring(wid) .. "/" .. tostring(count),
                headers = { ["X-Worker"] = tostring(wid) },
                body = '{"n":' .. tostring(count) .. '}'
            }
        end
        function response(status, headers, body)
            assert(status == 200)
        end
        function done(summary)
            assert(summary.requests == 2)
        end
    "#;

    let vm = LuaWorkerVm::new(script, 3).unwrap();
    let r1 = vm.call_request().unwrap().unwrap();
    assert_eq!(r1.method, "POST");
    assert_eq!(r1.path, "/items/3/1");
    assert_eq!(String::from_utf8(r1.body).unwrap(), r#"{"n":1}"#);
    assert!(r1.headers.iter().any(|(k, v)| k == "X-Worker" && v == "3"));

    let r2 = vm.call_request().unwrap().unwrap();
    assert_eq!(r2.path, "/items/3/2");

    vm.call_response(
        200,
        &[("Content-Type".into(), "application/json".into())],
        "ok",
    )
    .unwrap();
    vm.call_done(2, 100.0).unwrap();
}
