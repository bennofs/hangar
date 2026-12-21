{ lib, arm, commonConfig }:
let
  # Cloud Hypervisor presents virtio devices. Keep the subsystem cores,
  # software devices and guest-visible APIs from the Nixpkgs kernel.
  absent = [
    "DRM_AMDGPU" "DRM_RADEON" "DRM_NOUVEAU" "DRM_XE"
    "SND_PCI" "SND_HDA_INTEL" "SND_HDA_ACPI" "SND_USB" "SND_FIREWIRE" "SND_SOC"
    "MEDIA_USB_SUPPORT" "MEDIA_PCI_SUPPORT" "MEDIA_PLATFORM_DRIVERS"
    "INPUT_JOYSTICK" "INPUT_TOUCHSCREEN" "INPUT_TABLET"
    "ETHERNET" "USB_NET_DRIVERS"
    "ATA" "SCSI_MPT3SAS" "SCSI_MPT2SAS" "SCSI_MPI3MR"
    "SCSI_QLA_FC" "SCSI_QLA_ISCSI" "SCSI_LPFC" "SCSI_BFA_FC"
    "SCSI_PM8001" "SCSI_EFCT" "SCSI_SMARTPQI" "SCSI_HPSA"
    # These offload drivers would select ETHERNET again.
    "SCSI_BNX2X_FCOE" "SCSI_BNX2_ISCSI" "SCSI_CXGB3_ISCSI"
    "COMEDI_PCI_DRIVERS" "COMEDI_PCMCIA_DRIVERS" "COMEDI_USB_DRIVERS"
  ] ++ (if arm then [ "SND_HDA_TEGRA" ] else [ "DRM_I915" ]);

  # Keep WLAN itself for mac80211_hwsim.
  wifi = map (vendor: "WLAN_VENDOR_${vendor}") [
    "ADMTEK" "ATH" "ATMEL" "BROADCOM" "INTEL" "INTERSIL" "MARVELL"
    "MEDIATEK" "MICROCHIP" "PURELIFI" "RALINK" "REALTEK" "RSI"
    "SILABS" "ST" "TI" "ZYDAS" "QUANTENNA"
  ];

  # Drop Nixpkgs settings whose prompts disappear with their parent drivers.
  hidden = [
    "DRM_AMDGPU_CIK" "DRM_AMDGPU_SI" "DRM_AMDGPU_USERPTR"
    "DRM_AMD_ACP" "DRM_AMD_DC_FP" "DRM_AMD_DC_SI" "DRM_AMD_ISP"
    "DRM_AMD_SECURE_DISPLAY" "HSA_AMD" "HSA_AMD_P2P" "DRM_NOUVEAU_SVM"
    "SND_AC97_POWER_SAVE" "SND_AC97_POWER_SAVE_DEFAULT"
    "SND_HDA_CODEC_CS8409" "SND_HDA_INPUT_BEEP" "SND_HDA_PATCH_LOADER"
    "SND_HDA_POWER_SAVE_DEFAULT" "SND_HDA_RECONFIG"
    "SND_USB_AUDIO_MIDI_V2" "SND_USB_CAIAQ_INPUT"
    "JOYSTICK_PSXPAD_SPI_FF" "8139TOO_8129" "8139TOO_PIO" "R8169_LEDS"
    "RT2800USB_RT53XX" "RT2800USB_RT55XX" "RTW88" "RTW88_8822BE" "RTW88_8822CE"
    "ATA_BMDMA" "ATA_SFF" "SCSI_SAS_ATA" "SATA_MOBILE_LPM_POLICY"
  ] ++ lib.filter (lib.hasPrefix "SND_SOC_") (lib.attrNames commonConfig)
    ++ lib.optionals arm [ "NET_VENDOR_MEDIATEK" "MT798X_WMAC" "DRM_VC4_HDMI_CEC" ]
    ++ lib.optionals (!arm) [ "DRM_I915_GVT" "DRM_I915_GVT_KVMGT" ];
in
lib.genAttrs (absent ++ wifi) (_: lib.mkForce lib.kernel.no)
// lib.genAttrs hidden (_: lib.mkForce lib.kernel.unset)
