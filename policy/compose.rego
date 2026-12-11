package main

import rego.v1

deny contains msg if {
  some name
  svc := input.services[name]
  svc.privileged == true
  msg := sprintf("%s : privileged:true interdit (Module A)", [name])
}

deny contains msg if {
  some name, i
  vol := input.services[name].volumes[i]
  contains(vol, "docker.sock")
  msg := sprintf("%s : montage de docker.sock interdit (Etape 3)", [name])
}

deny contains msg if {
  some name, i
  port := input.services[name].ports[i]
  contains(sprintf("%v", [port]), "5432")
  msg := sprintf("%s : base de donnees publiee sur l'hote (B.4)", [name])
}

warn contains msg if {
  some name
  svc := input.services[name]
  not "ALL" in object.get(svc, "cap_drop", [])
  msg := sprintf("%s : cap_drop: [ALL] absent", [name])
}

warn contains msg if {
  some name
  svc := input.services[name]
  not "no-new-privileges:true" in object.get(svc, "security_opt", [])
  msg := sprintf("%s : no-new-privileges absent", [name])
}
