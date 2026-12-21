{"Version":"2012-10-17","Statement":[
{"Sid":"EcrPullPrefixRepos","Effect":"Allow","Action":["ecr:GetDownloadUrlForLayer","ecr:BatchGetImage","ecr:BatchCheckLayerAvailability","ecr:DescribeImages","ecr:ListImages","ecr:DescribeRepositories"],"Resource":"arn:aws:ecr:__REGION__:__ACCOUNT__:repository/__PREFIX__-*"},
{"Sid":"EcrPushDemoRepo","Effect":"Allow","Action":["ecr:InitiateLayerUpload","ecr:UploadLayerPart","ecr:CompleteLayerUpload","ecr:PutImage"],"Resource":"arn:aws:ecr:__REGION__:__ACCOUNT__:repository/__PREFIX__-demo"},
{"Sid":"EcrAuthToken","Effect":"Allow","Action":"ecr:GetAuthorizationToken","Resource":"*","Condition":{"StringEquals":{"aws:RequestedRegion":"__REGION__"}}}
]}
