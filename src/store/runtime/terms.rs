use super::*;
impl Runtime {
    /// Decline presentation of Apple's known terms page so the caller receives
    /// the original finance response and handles terms through the account API.
    pub(super) fn install_terms_adapter(&mut self) -> Result<(), ClientError> {
        let guest = self.engine.guest();
        let mut state = self
            .state
            .lock()
            .map_err(|_| failure("Store state lock poisoned"))?;
        let class = "AMSFinanceActionResponse";
        let selector = "handleGotoURL:taskInfo:gotoType:accountURL:tidContinue:retryOnSuccess:";
        let key = (class.to_owned(), selector.to_owned(), true);
        if state.terms_adapter_installed {
            return Ok(());
        }
        let implementation = state.lookup(class, selector, true);
        if implementation == 0 {
            return Err(failure("missing Store terms action handler"));
        }
        let block = state.host_block(
            guest,
            Arc::new(move |state, guest| {
                let value = state.arg(guest, 2)?;
                let url = state.string(value)?;
                if !crate::api::terms::terms_page(&url) {
                    let args = (0..8)
                        .map(|i| state.arg(guest, i))
                        .collect::<Result<Vec<_>, _>>()?;
                    return state.callback_then(
                        guest,
                        implementation,
                        &args,
                        Box::new(|_, _| Ok(())),
                    );
                }
                let domain = state.new_object(
                    guest,
                    "NSString",
                    Value::String("IPAToolStoreTerms".into()),
                )?;
                let code = state.new_object(guest, "NSNumber", Value::Integer(1))?;
                let info =
                    state.new_object(guest, "NSDictionary", Value::Dictionary(HashMap::new()))?;
                let error = state.new_object(
                    guest,
                    "NSError",
                    Value::Dictionary(HashMap::from([
                        ("domain".into(), domain),
                        ("code".into(), code),
                        ("userInfo".into(), info),
                    ])),
                )?;
                let receiver = state.class_definitions[*state
                    .classes
                    .get("AMSPromise")
                    .ok_or_else(|| failure("missing Store promise class"))?]
                .address;
                state.delegate_call(
                    guest,
                    receiver,
                    "promiseWithError:",
                    vec![error],
                    Box::new(|_, _| Ok(())),
                )
            }),
        )?;
        state.methods.insert(key, read64(guest, block + 16)?);
        state.terms_adapter_installed = true;
        Ok(())
    }
}
