property prop_canonical_hex_length
  forall s: Utf8
  invariant conspectus_spec_prop_hex(s) == true
  max_cases 32
  shrink_max_steps 8
end

property prop_valid_path_rejects_dot
  forall s: Utf8
  invariant conspectus_spec_prop_dot(s) == true
  max_cases 16
  shrink_max_steps 8
end

scenario conspectus_policy_checks
  entry conspectus_valid_path
  seed 42
  event at 0ms input "src/main.go"
  assert path_ok conspectus_valid_path("src/main.go") == true "path hygiene"
  assert suite_ok conspectus_spec_check_all() == true "core conspectus policy checks pass"
end
