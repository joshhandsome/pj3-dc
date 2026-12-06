package model

import (
	"testing"

	"gopkg.in/yaml.v2"
)

func TestSecondDataPlanePortFromConfig(t *testing.T) {
	t.Run("UE", func(t *testing.T) {
		data := []byte("ue:\n  ranDataPlanePort: 31414\n  ranDataPlanePort2: 31416\n")
		var config UeConfig
		if err := yaml.Unmarshal(data, &config); err != nil {
			t.Fatal(err)
		}
		if config.Ue.RanDataPlanePort != 31414 || config.Ue.RanDataPlanePort2 != 31416 {
			t.Fatal("both configured UE data-plane ports must be decoded")
		}
	})
	t.Run("gNB", func(t *testing.T) {
		data := []byte("gnb:\n  ranDataPlanePort: 31414\n  ranDataPlanePort2: 31416\n")
		var config GnbConfig
		if err := yaml.Unmarshal(data, &config); err != nil {
			t.Fatal(err)
		}
		if config.Gnb.RanDataPlanePort != 31414 || config.Gnb.RanDataPlanePort2 != 31416 {
			t.Fatal("both configured gNB data-plane ports must be decoded")
		}
	})
}
