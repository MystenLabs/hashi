// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

mod common;

use anyhow::Context;
use anyhow::Result;
use move_binary_format::CompiledModule;
use move_binary_format::file_format::Bytecode;
use move_binary_format::file_format::DatatypeHandleIndex;
use move_binary_format::file_format::FunctionHandle;
use move_binary_format::file_format::SignatureToken;
use move_binary_format::file_format::Visibility;
use move_core_types::account_address::AccountAddress;

fn is_datatype(
    module: &CompiledModule,
    index: DatatypeHandleIndex,
    address: AccountAddress,
    module_name: &str,
    name: &str,
) -> bool {
    let handle = module.datatype_handle_at(index);
    let owner = module.module_handle_at(handle.module);
    *module.address_identifier_at(owner.address) == address
        && module.identifier_at(owner.name).as_str() == module_name
        && module.identifier_at(handle.name).as_str() == name
}

fn is_hashi(module: &CompiledModule, token: &SignatureToken, package: AccountAddress) -> bool {
    matches!(token, SignatureToken::Datatype(index)
        if is_datatype(module, *index, package, "hashi", "Hashi"))
}

fn is_root(module: &CompiledModule, token: &SignatureToken, package: AccountAddress) -> bool {
    matches!(token, SignatureToken::MutableReference(inner) if is_hashi(module, inner, package))
}

fn counts_as_an_object(module: &CompiledModule, index: DatatypeHandleIndex) -> bool {
    module.datatype_handle_at(index).abilities.has_key()
        || is_datatype(module, index, AccountAddress::TWO, "object", "UID")
        || is_datatype(module, index, AccountAddress::TWO, "balance", "Supply")
}

fn stores_its_phantom_arguments(module: &CompiledModule, index: DatatypeHandleIndex) -> bool {
    is_datatype(module, index, AccountAddress::TWO, "table_vec", "TableVec")
}

fn mentions_receiving(module: &CompiledModule, token: &SignatureToken) -> bool {
    let receiving = |index: &DatatypeHandleIndex| {
        is_datatype(module, *index, AccountAddress::TWO, "transfer", "Receiving")
    };
    match token {
        SignatureToken::Datatype(index) => receiving(index),
        SignatureToken::DatatypeInstantiation(instantiation) => {
            let (index, arguments) = &**instantiation;
            receiving(index)
                || arguments
                    .iter()
                    .any(|argument| mentions_receiving(module, argument))
        }
        SignatureToken::Vector(inner)
        | SignatureToken::Reference(inner)
        | SignatureToken::MutableReference(inner) => mentions_receiving(module, inner),
        _ => false,
    }
}

fn holds_an_object(
    module: &CompiledModule,
    function: &FunctionHandle,
    token: &SignatureToken,
) -> bool {
    match token {
        SignatureToken::Datatype(index) => counts_as_an_object(module, *index),
        SignatureToken::DatatypeInstantiation(instantiation) => {
            let (index, arguments) = &**instantiation;
            counts_as_an_object(module, *index)
                || arguments
                    .iter()
                    .zip(&module.datatype_handle_at(*index).type_parameters)
                    .any(|(argument, parameter)| {
                        (!parameter.is_phantom || stores_its_phantom_arguments(module, *index))
                            && holds_an_object(module, function, argument)
                    })
        }
        SignatureToken::Vector(inner) => holds_an_object(module, function, inner),
        SignatureToken::TypeParameter(index) => {
            let constraints = function.type_parameters[usize::from(*index)];
            !constraints.has_copy() && !constraints.has_drop()
        }
        _ => false,
    }
}

fn changes_an_object(
    module: &CompiledModule,
    function: &FunctionHandle,
    token: &SignatureToken,
) -> bool {
    match token {
        SignatureToken::Reference(_) => false,
        SignatureToken::MutableReference(inner) => holds_an_object(module, function, inner),
        _ => holds_an_object(module, function, token),
    }
}

fn type_name(module: &CompiledModule, token: &SignatureToken) -> String {
    let name = |index: &DatatypeHandleIndex| {
        let handle = module.datatype_handle_at(*index);
        format!(
            "{}::{}",
            module.identifier_at(module.module_handle_at(handle.module).name),
            module.identifier_at(handle.name)
        )
    };
    match token {
        SignatureToken::MutableReference(inner) => format!("&mut {}", type_name(module, inner)),
        SignatureToken::Vector(inner) => format!("vector<{}>", type_name(module, inner)),
        SignatureToken::Datatype(index) => name(index),
        SignatureToken::DatatypeInstantiation(instantiation) => {
            let (index, arguments) = &**instantiation;
            let arguments: Vec<String> = arguments
                .iter()
                .map(|argument| type_name(module, argument))
                .collect();
            format!("{}<{}>", name(index), arguments.join(", "))
        }
        _ => format!("{token:?}"),
    }
}

#[test]
fn every_state_change_takes_the_shared_hashi_object() -> Result<()> {
    let modules = common::build_current_source()?;
    let package = *modules[0].self_id().address();
    let mut transfers = Vec::new();
    let mut receiving = Vec::new();
    let mut withdrawing = Vec::new();
    let mut returning = Vec::new();
    let mut skipping_the_root = Vec::new();
    let mut other_objects = Vec::new();
    for module in &modules {
        for definition in module.function_defs() {
            let function = module.function_handle_at(definition.function);
            let name = format!(
                "{}::{}",
                module.self_id().name(),
                module.identifier_at(function.name)
            );
            for instruction in definition.code.iter().flat_map(|code| &code.code) {
                let Bytecode::CallGeneric(index) = instruction else {
                    continue;
                };
                let instantiation = module.function_instantiation_at(*index);
                let callee = module.function_handle_at(instantiation.handle);
                let callee_module = module.module_handle_at(callee.module);
                if *module.address_identifier_at(callee_module.address) != AccountAddress::TWO {
                    continue;
                }
                let callee_module_name = module.identifier_at(callee_module.name).as_str();
                let callee_name = module.identifier_at(callee.name).as_str();
                if callee_module_name == "transfer" {
                    let object = &module.signature_at(instantiation.type_parameters).0[0];
                    transfers.push(format!(
                        "{name}: {callee_name}<{}>",
                        type_name(module, object)
                    ));
                }
                if (callee_module_name, callee_name) == ("balance", "withdraw_funds_from_object") {
                    withdrawing.push(name.clone());
                }
            }
            if !definition.is_entry && definition.visibility != Visibility::Public {
                continue;
            }
            let parameters = &module.signature_at(function.parameters).0;
            if parameters
                .iter()
                .any(|parameter| mentions_receiving(module, parameter))
            {
                receiving.push(name.clone());
            }
            if module
                .signature_at(function.return_)
                .0
                .iter()
                .any(|token| changes_an_object(module, function, token))
            {
                returning.push(name.clone());
            }
            let takes_hashi = parameters
                .iter()
                .any(|parameter| is_root(module, parameter, package));
            let others: Vec<String> = parameters
                .iter()
                .filter(|parameter| {
                    changes_an_object(module, function, parameter)
                        && !is_root(module, parameter, package)
                })
                .map(|parameter| type_name(module, parameter))
                .collect();
            if !others.is_empty() {
                if !takes_hashi {
                    skipping_the_root.push(name.clone());
                }
                other_objects.push(format!("{name}: {}", others.join(", ")));
            }
        }
    }
    assert_eq!(transfers, ["hashi::init: share_object<hashi::Hashi>"]);
    assert_eq!(
        other_objects,
        ["hashi::finish_publish: package::UpgradeCap, &mut coin_registry::CoinRegistry"]
    );
    assert!(receiving.is_empty(), "{receiving:?}");
    assert!(withdrawing.is_empty(), "{withdrawing:?}");
    assert!(returning.is_empty(), "{returning:?}");
    assert!(skipping_the_root.is_empty(), "{skipping_the_root:?}");
    Ok(())
}

#[test]
fn archive_confirmed_withdrawals_stays_callable_by_anyone() -> Result<()> {
    let modules = common::build_current_source()?;
    let package = *modules[0].self_id().address();
    let withdraw = modules
        .iter()
        .find(|module| module.self_id().name().as_str() == "withdraw")
        .context("no withdraw module")?;
    let barrier = withdraw
        .function_defs()
        .iter()
        .find(|definition| {
            let function = withdraw.function_handle_at(definition.function);
            withdraw.identifier_at(function.name).as_str() == "archive_confirmed_withdrawals"
        })
        .context("no archive_confirmed_withdrawals")?;
    assert!(barrier.is_entry || barrier.visibility == Visibility::Public);
    let function = withdraw.function_handle_at(barrier.function);
    assert!(
        function.type_parameters.is_empty(),
        "{:?}",
        function.type_parameters
    );
    let returns = &withdraw.signature_at(function.return_).0;
    assert!(returns.is_empty(), "{returns:?}");
    let parameters = &withdraw.signature_at(function.parameters).0;
    assert!(
        matches!(parameters.as_slice(), [root, SignatureToken::Vector(address)]
            if is_root(withdraw, root, package) && **address == SignatureToken::Address),
        "{parameters:?}"
    );
    Ok(())
}
