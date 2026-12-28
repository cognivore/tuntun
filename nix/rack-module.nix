# A session owns its worker. Switching the /etc link selects the executable
# for the next login without replacing any listening service.
{ self }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.tuntun-rack;
  inherit (lib) mkOption types;
  key = types.strMatching "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}";
  root = "/var/lib/tuntun-rack";
  account = name: "octo-${name}";
  names = builtins.attrNames cfg.accounts;
  hosts = lib.mapAttrsToList (name: spec: { inherit name; inherit (spec) slot; }) cfg.accounts;
  policy = pkgs.writeText "rack-policy.json" (builtins.toJSON {
    version = 1;
    inherit hosts;
    inherit (cfg) address domain;
  });
  command = role: name: public:
    ''restrict,command="/etc/tuntun-rack/bin/tuntun-server rack ${role} ${name}" ${public}'';
  perAccount = make: lib.mapAttrs' (name: spec: lib.nameValuePair (account name) (make name spec)) cfg.accounts;
in
{
  options.services.tuntun-rack = {
    enable = lib.mkEnableOption "SSH-activated, independent Tuntun rack sessions";
    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.tuntun-server;
    };
    domain = mkOption { type = types.str; };
    address = mkOption { type = types.str; };
    operatorKey = mkOption {
      type = key;
      description = "Bare Ed25519 operator key for invitation, pin and connection commands.";
    };
    accounts = mkOption {
      type = types.attrsOf (types.submodule {
        options = {
          slot = mkOption { type = types.strMatching "[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?"; };
          issuerKeys = mkOption {
            type = types.listOf key;
            default = [ ];
            description = "Additional keys permitted only to prepare this slot.";
          };
        };
      });
    };
    dns = {
      enable = lib.mkEnableOption "manual publication of exact SSH A records";
      apiKeyFile = mkOption { type = types.path; };
      secretKeyFile = mkOption { type = types.path; };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = config.services.openssh.enable;
        message = "The rack needs an existing OpenSSH service with per-user authorized keys.";
      }
      {
        assertion = names != [ ] && builtins.length names <= 64
          && lib.all (name: builtins.match "[a-z]([a-z0-9-]{0,22}[a-z0-9])?" name != null) names
          && lib.allUnique (map (h: h.slot) hosts);
        message = "Use 1–64 distinct rack slots and lowercase DNS labels of at most 24 bytes.";
      }
      {
        assertion = lib.all (spec: lib.allUnique ([ cfg.operatorKey ] ++ spec.issuerKeys))
          (builtins.attrValues cfg.accounts);
        message = "Each account requires separate operator and preparation keys.";
      }
    ];

    environment.etc."tuntun-rack".source = pkgs.linkFarm "tuntun-rack" [
      { name = "policy.json"; path = policy; }
      { name = "bin"; path = "${cfg.package}/bin"; }
    ];
    users.groups = perAccount (_: _: { });
    users.users = perAccount (name: spec: {
      isSystemUser = true;
      group = account name;
      shell = pkgs.bashInteractive;
      home = "${root}/${name}";
      homeMode = "0700";
      createHome = true;
      openssh.authorizedKeys.keys = [ (command "operator" name cfg.operatorKey) ]
        ++ map (command "issuer" name) spec.issuerKeys;
    });
    systemd.tmpfiles.rules = [ "d ${root} 0711 root root -" ]
      ++ map (name: "d ${root}/${name}/.ssh 0700 ${account name} ${account name} -") names;

    systemd.services.tuntun-rack-dns = lib.mkIf cfg.dns.enable {
      description = "Publish missing Tuntun rack SSH records on explicit request";
      restartIfChanged = false;
      serviceConfig = {
        Type = "oneshot";
        DynamicUser = true;
        LoadCredential = [
          "porkbun-api-key:${cfg.dns.apiKeyFile}"
          "porkbun-secret-key:${cfg.dns.secretKeyFile}"
        ];
        ExecStart = "${cfg.package}/bin/tuntun-server --config ${policy} rack dns";
        TimeoutStartSec = 120;
        ProtectHome = true;
        PrivateTmp = true;
        NoNewPrivileges = true;
      };
    };
  };
}
