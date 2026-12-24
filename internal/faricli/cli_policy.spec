property prop_cli_action_exact
  forall s: Utf8
  invariant conspectus_cli_spec_prop_action(s) == true
  max_cases 16
  shrink_max_steps 8
end

scenario conspectus_cli_policy_checks
  entry conspectus_cli_spec_check_all
  seed 42
  assert suite_ok conspectus_cli_spec_check_all() == true "core conspectus cli checks pass"
end
